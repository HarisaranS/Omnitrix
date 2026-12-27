package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

const failedRecordLimit = 1000
const failedPayloadLimit = 32 << 10

func quarantineFailures(ctx context.Context, tx pgx.Tx, c collector, records []json.RawMessage, results []intakeResult) error {
	var count int
	counted := false
	for i := range results {
		result := &results[i]
		if result.Status != "invalid" && result.Status != "conflict" {
			continue
		}
		if !counted {
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM omnitrix.failed_records WHERE tenant=$1", c.Tenant).Scan(&count); err != nil {
				return err
			}
			counted = true
		}
		digest := sha256.Sum256(records[i])
		err := tx.QueryRow(ctx, `SELECT id::text FROM omnitrix.failed_records
			WHERE tenant=$1 AND source=$2 AND fingerprint=$3`, c.Tenant, c.Source, digest[:]).Scan(&result.QuarantineID)
		if err == nil {
			continue
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if count >= failedRecordLimit {
			result.QuarantineStatus = "capacity"
			continue
		}
		var payload []byte
		if result.Status == "invalid" && c.DefenderTenant == "" && c.M365Tenant == "" && c.WorkspaceCustomer == "" && c.OktaOrg == "" && c.SentinelWorkspace == "" && c.FalconCID == "" && c.SentinelOneAccount == "" && c.SentinelOneCloudSite == "" && c.CortexXDRHost == "" && c.CortexXSOARHost == "" && c.SplunkSOARAccount == "" && c.QRadarSOARAccount == "" && c.ServiceNowSIRAccount == "" && c.VisionOneAccount == "" && c.VisionOneOATCustomer == "" && c.QRadarAccount == "" && len(records[i]) <= failedPayloadLimit && utf8.Valid(records[i]) {
			payload = records[i]
		}
		if err := tx.QueryRow(ctx, `INSERT INTO omnitrix.failed_records(tenant,source,source_event_id,reason,fingerprint,payload)
			VALUES($1,$2,nullif($3,''),$4,$5,$6) RETURNING id::text`,
			c.Tenant, c.Source, result.ID, result.Status, digest[:], payload).Scan(&result.QuarantineID); err != nil {
			return err
		}
		count++
	}
	return nil
}

type failedRecord struct {
	ID            string    `json:"id"`
	Source        string    `json:"source"`
	SourceID      *string   `json:"source_event_id,omitempty"`
	Reason        string    `json:"reason"`
	CreatedAt     time.Time `json:"created_at"`
	ReplayEventID *string   `json:"replay_event_id,omitempty"`
	Payload       string    `json:"payload,omitempty"`
	Replayable    bool      `json:"replayable"`
}

func (s server) failedRecords(w http.ResponseWriter, r *http.Request, p session) {
	after, ok := cursor(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	q := r.URL.Query()
	term := strings.TrimSpace(q.Get("q"))
	state := q.Get("state")
	limit := pageSize
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > pageSize {
			problem(w, http.StatusBadRequest, "Choose between 1 and 50 failed records per page.")
			return
		}
		limit = n
	}
	if len(term) > 160 || !utf8.ValidString(term) || strings.ContainsRune(term, 0) ||
		!slices.Contains([]string{"", "invalid", "conflict", "replayed"}, state) {
		problem(w, http.StatusBadRequest, "Invalid failed-record filter.")
		return
	}
	result := page[failedRecord]{Items: []failedRecord{}}
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text,source,source_event_id,reason,created_at,replayed_event_id::text,
			reason='invalid' AND replayed_event_id IS NULL AND (payload IS NOT NULL OR source_event_id IS NOT NULL)
			FROM omnitrix.failed_records WHERE tenant=$1 AND ($2='' OR (created_at,id) <
				(SELECT created_at,id FROM omnitrix.failed_records WHERE tenant=$1 AND id=nullif($2,'')::uuid))
			AND ($4='' OR strpos(lower(source),lower($4))>0 OR strpos(lower(source_event_id),lower($4))>0)
			AND ($5='' OR ($5='replayed' AND replayed_event_id IS NOT NULL) OR ($5=reason AND replayed_event_id IS NULL))
			ORDER BY created_at DESC,id DESC LIMIT $3`, p.Tenant, after, limit+1, term, state)
		if err != nil {
			return err
		}
		result.Items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (failedRecord, error) {
			var f failedRecord
			err := row.Scan(&f.ID, &f.Source, &f.SourceID, &f.Reason, &f.CreatedAt, &f.ReplayEventID, &f.Replayable)
			return f, err
		})
		return err
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		result.Next = result.Items[limit-1].ID
	}
	reply(w, http.StatusOK, result)
}

func (s server) failedRecordDetail(w http.ResponseWriter, r *http.Request, p session) {
	id, ctx := r.PathValue("id"), r.Context()
	var result failedRecord
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		var payload []byte
		if err := tx.QueryRow(ctx, `SELECT id::text,source,source_event_id,reason,created_at,replayed_event_id::text,payload
			FROM omnitrix.failed_records WHERE tenant=$1 AND id=$2`, p.Tenant, id).
			Scan(&result.ID, &result.Source, &result.SourceID, &result.Reason, &result.CreatedAt, &result.ReplayEventID, &payload); err != nil {
			return err
		}
		result.Payload = string(payload)
		result.Replayable = result.Reason == "invalid" && result.ReplayEventID == nil && (len(payload) > 0 || result.SourceID != nil)
		return auditRead(ctx, tx, p, "intake.quarantine_read", id, map[string]string{"source": result.Source})
	})
	if err != nil {
		dbError(w, err)
		return
	}
	reply(w, http.StatusOK, result)
}

var errReplayInvalid = errors.New("invalid replay payload")
var errReplayUnsafe = errors.New("record cannot be replayed")

func (s server) replayFailedRecord(w http.ResponseWriter, r *http.Request, p session) {
	var input struct {
		Record json.RawMessage `json:"record"`
	}
	if !readJSON(w, r, failedPayloadLimit+1024, &input) {
		return
	}
	id, ctx := r.PathValue("id"), r.Context()
	var eventID string
	err := s.db.transaction(ctx, p.Tenant, func(tx pgx.Tx) error {
		// Intake and replay acquire the same tenant lock before inspecting or changing a failed record.
		if err := lockIntake(ctx, tx, p.Tenant); err != nil {
			return err
		}
		var source, reason string
		var original, existing *string
		var hasPayload bool
		if err := tx.QueryRow(ctx, `SELECT source,source_event_id,reason,replayed_event_id::text,payload IS NOT NULL
			FROM omnitrix.failed_records WHERE tenant=$1 AND id=$2 FOR UPDATE`, p.Tenant, id).
			Scan(&source, &original, &reason, &existing, &hasPayload); err != nil {
			return err
		}
		if existing != nil {
			eventID = *existing
			return nil
		}
		if reason != "invalid" || (original == nil && !hasPayload) {
			return errReplayUnsafe
		}
		cred := collector{Tenant: p.Tenant, Source: source}
		policies := s.config.sources[p.Tenant]
		index := slices.IndexFunc(policies, func(entry sourcePolicy) bool { return entry.Source == source })
		if index >= 0 {
			cred.DefenderTenant = policies[index].DefenderTenant
			cred.M365Tenant = policies[index].M365Tenant
			cred.WorkspaceCustomer = policies[index].WorkspaceCustomer
			cred.OktaOrg = policies[index].OktaOrg
			cred.SentinelWorkspace = policies[index].SentinelWorkspace
			cred.FalconCID = policies[index].FalconCID
			cred.SentinelOneAccount = policies[index].SentinelOneAccount
			cred.SentinelOneCloudSite = policies[index].SentinelOneCloudSite
			cred.CortexXDRHost = policies[index].CortexXDRHost
			cred.CortexXSOARHost = policies[index].CortexXSOARHost
			cred.SplunkSOARAccount = policies[index].SplunkSOARAccount
			cred.QRadarSOARAccount = policies[index].QRadarSOARAccount
			cred.ServiceNowSIRAccount = policies[index].ServiceNowSIRAccount
			cred.VisionOneAccount = policies[index].VisionOneAccount
			cred.VisionOneOATCustomer = policies[index].VisionOneOATCustomer
			cred.QRadarAccount = policies[index].QRadarAccount
		} else {
			if len(s.config.setupAdmins[p.Tenant]) == 0 {
				return errReplayUnsafe
			}
			err := tx.QueryRow(ctx, `SELECT coalesce(defender_tenant_id,'') FROM omnitrix.setup_collectors
				WHERE tenant=$1 AND source=$2 AND credential_digest IS NOT NULL AND provider<>'misp'`, p.Tenant, source).Scan(&cred.DefenderTenant)
			if errors.Is(err, pgx.ErrNoRows) {
				return errReplayUnsafe
			}
			if err != nil {
				return err
			}
		}
		var corrected ingestRecord
		if len(input.Record) > failedPayloadLimit || !utf8.Valid(input.Record) || decodeStrict(bytes.NewReader(input.Record), &corrected) != nil ||
			!identifier.MatchString(corrected.ID) || (original != nil && corrected.ID != *original) {
			return errReplayInvalid
		}
		batch, err := prepareIntake([]json.RawMessage{input.Record}, cred)
		if err != nil {
			return err
		}
		results, err := batch.persist(ctx, tx, cred, true)
		if err != nil {
			return err
		}
		switch results[0].Status {
		case "invalid", "tenant_mismatch":
			return errReplayInvalid
		case "conflict":
			return errReplayUnsafe
		}
		if err := tx.QueryRow(ctx, "SELECT id::text FROM omnitrix.events WHERE tenant=$1 AND source=$2 AND source_event_id=$3",
			p.Tenant, source, corrected.ID).Scan(&eventID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE omnitrix.failed_records SET replayed_at=statement_timestamp(),replayed_event_id=$3,payload=NULL
			WHERE tenant=$1 AND id=$2`, p.Tenant, id, eventID); err != nil {
			return err
		}
		return auditRead(ctx, tx, p, "intake.quarantine_replayed", id, map[string]string{"source": source, "event_id": eventID, "result": results[0].Status})
	})
	switch {
	case errors.Is(err, errReplayInvalid):
		problem(w, http.StatusBadRequest, "Provide a valid intake record and preserve the original event ID when present.")
	case errors.Is(err, errReplayUnsafe):
		problem(w, http.StatusConflict, "Replay requires a valid record reference and active event source, and cannot overwrite an existing event.")
	case errors.Is(err, errIntakeQuota):
		respondIntakeQuota(w)
	case errors.Is(err, errBacklog):
		w.Header().Set("Retry-After", "5")
		problem(w, http.StatusServiceUnavailable, "Tenant backlog is full. Retry later.")
	case err != nil:
		dbError(w, err)
	default:
		reply(w, http.StatusOK, map[string]string{"event_id": eventID})
	}
}
