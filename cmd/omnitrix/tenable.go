package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type tenableRecord struct {
	Asset  struct{ UUID, FQDN, IPv4 string }
	Plugin struct {
		ID    int64
		Name  string
		CVSS3 *float64 `json:"cvss3_base_score"`
		CVSS  *float64 `json:"cvss_base_score"`
	}
	Port struct {
		Port     *int
		Protocol string
	}
	State string
	Found time.Time `json:"last_found"`
	Fixed time.Time `json:"last_fixed"`
}
type tenableClient struct {
	http *http.Client
	key  string
	poll time.Duration
}

func (c tenableClient) request(ctx context.Context, path string, dst any) error {
	method := http.MethodGet
	var body []byte
	if path == "" {
		method = http.MethodPost
		body = []byte(`{"num_assets":50,"filters":{"state":["OPEN","REOPENED","FIXED"],"severity":["LOW","MEDIUM","HIGH","CRITICAL"],"since":1}}`)
	}
	for attempt := 0; attempt < 4; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, "https://cloud.tenable.com/vulns/export"+path, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("X-ApiKeys", c.key)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		resp, err := c.http.Do(req)
		wait := c.poll << attempt
		if err == nil {
			code := resp.StatusCode
			if code == 200 || code == 202 {
				defer resp.Body.Close()
				reader := &io.LimitedReader{R: resp.Body, N: 64 << 20}
				dec := json.NewDecoder(reader)
				if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF || reader.N <= 0 {
					return errors.New("invalid or oversized Tenable response")
				}
				return nil
			}
			resp.Body.Close()
			if code != 429 && code < 500 {
				return fmt.Errorf("Tenable export HTTP %d", code)
			}
			if n, e := strconv.Atoi(resp.Header.Get("Retry-After")); e == nil && n > 0 {
				if n > 300 {
					return errors.New("Tenable requested a later retry")
				}
				wait = time.Duration(n) * time.Second
			}
		}
		if attempt < 3 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
	}
	return errors.New("Tenable export unavailable after retries")
}

func (c tenableClient) sync(ctx context.Context, s store, tenant string, bindings map[string]string) error {
	var job struct {
		ID string `json:"export_uuid"`
	}
	if err := c.request(ctx, "", &job); err != nil {
		return err
	}
	if !uuidPattern.MatchString(job.ID) {
		return errors.New("invalid Tenable job ID")
	}
	path := "/" + job.ID
	for {
		var status struct {
			Status    string
			Available []int `json:"chunks_available"`
			Failed    []int `json:"chunks_failed"`
			Cancelled []int `json:"chunks_cancelled"`
		}
		if err := c.request(ctx, path+"/status", &status); err != nil {
			return err
		}
		switch status.Status {
		case "QUEUED", "PROCESSING", "PENDING":
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(c.poll):
				continue
			}
		case "FINISHED":
			if len(status.Failed)+len(status.Cancelled) > 0 {
				return errors.New("incomplete Tenable export")
			}
		default:
			return errors.New("Tenable export did not finish")
		}
		counts := map[string]int{}
		for _, chunk := range status.Available {
			if chunk < 0 {
				return errors.New("invalid chunk")
			}
			var records []tenableRecord
			if err := c.request(ctx, path+"/chunks/"+strconv.Itoa(chunk), &records); err != nil {
				return err
			}
			for _, rec := range records {
				result, err := s.applyTenable(ctx, tenant, rec, bindings[strings.ToLower(rec.Asset.UUID)])
				if err != nil {
					return err
				}
				counts[result]++
			}
		}
		slog.Info("Tenable export processed", "workspace", tenant, "counts", counts)
		if counts["conflict"] > 0 || counts["invalid"] > 0 || counts["unmatched"] > 0 {
			return errTenableReview
		}
		return nil
	}
}

func runTenable(ctx context.Context, s store, tenants []string) error {
	tenant := os.Getenv("OMNITRIX_TENABLE_TENANT")
	if !slices.Contains(tenants, tenant) {
		return errors.New("configure a valid OMNITRIX_TENABLE_TENANT")
	}
	keys := []string{}
	for _, name := range []string{"TENABLE_ACCESS_KEY", "TENABLE_SECRET_KEY"} {
		v, e := secretSetting(name)
		if e != nil || len(v) < 16 || strings.ContainsAny(v, "; \r\n\t") {
			return errors.New("invalid Tenable key configuration")
		}
		keys = append(keys, v)
	}
	var bindings map[string]string
	if path := os.Getenv("TENABLE_ASSET_MAP_FILE"); path != "" {
		data, e := os.ReadFile(path)
		if e != nil || json.Unmarshal(data, &bindings) != nil {
			return errors.New("cannot load Tenable asset map")
		}
		for k, v := range bindings {
			if !uuidPattern.MatchString(k) || !uuidPattern.MatchString(v) || strings.ToLower(k) != k {
				return errors.New("invalid asset map UUID")
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Minute)
	defer cancel()
	c := tenableClient{&http.Client{Timeout: 90 * time.Second, CheckRedirect: noRedirect}, "accessKey=" + keys[0] + "; secretKey=" + keys[1], 3 * time.Second}
	if err := c.sync(ctx, s, tenant, bindings); err != nil {
		slog.Error("Tenable sync failed", "type", errorType(err))
		return err
	}
	return nil
}

func (s store) applyTenable(ctx context.Context, tenant string, r tenableRecord, mapped string) (string, error) {
	r.State = strings.ToUpper(r.State)
	at := r.Found
	fixed := r.State == "FIXED"
	if fixed {
		at = r.Fixed
	}
	protocol := strings.ToUpper(r.Port.Protocol)
	score := r.Plugin.CVSS3
	if score == nil {
		score = r.Plugin.CVSS
	}
	fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Asset.FQDN), "."))
	if _, err := netip.ParseAddr(fqdn); err == nil {
		fqdn = ""
	}
	if strings.ContainsRune(fqdn+r.Plugin.Name, 0) || !uuidPattern.MatchString(r.Asset.UUID) || r.Plugin.ID <= 0 || r.Port.Port == nil || *r.Port.Port < 0 || *r.Port.Port > 65535 ||
		!slices.Contains([]string{"TCP", "UDP", "ICMP", "OTHER", "UNKNOWN"}, protocol) || len(fqdn) > 253 ||
		!slices.Contains([]string{"OPEN", "REOPENED", "FIXED"}, r.State) || at.IsZero() || at.After(time.Now().Add(5*time.Minute)) ||
		(fixed && at.Before(r.Found)) || (!fixed && (score == nil || *score < 0 || *score > 10 || strings.TrimSpace(r.Plugin.Name) == "")) {
		return "invalid", nil
	}
	at = at.UTC().Truncate(time.Microsecond)
	port := *r.Port.Port
	conflict := errors.New("manual finding exists")
	result := "unchanged"
	err := s.transaction(ctx, tenant, func(tx pgx.Tx) error {
		var asset string
		err := tx.QueryRow(ctx, `INSERT INTO omnitrix.tenable_assets AS t(tenant,external_id,fqdn) VALUES($1,$2,$3)
 ON CONFLICT(tenant,external_id) DO UPDATE SET fqdn=excluded.fqdn RETURNING coalesce(asset_id::text,'')`, tenant, r.Asset.UUID, fqdn).Scan(&asset)
		if err != nil {
			return err
		}
		if mapped != "" && asset != "" && !strings.EqualFold(asset, mapped) {
			result = "unmatched"
			return nil
		}
		if asset == "" {
			rows, e := tx.Query(ctx, `SELECT id::text,coalesce(host(ip),'') FROM omnitrix.assets WHERE tenant=$1 AND
 (id=nullif($2,'')::uuid OR ($2='' AND position('.' in $3)>0 AND lower(rtrim(hostname,'.'))=$3)) LIMIT 2 FOR KEY SHARE`, tenant, mapped, fqdn)
			if e != nil {
				return e
			}
			type candidate struct{ ID, IP string }
			matches, e := pgx.CollectRows(rows, pgx.RowToStructByPos[candidate])
			if e != nil {
				return e
			}
			if len(matches) != 1 || mapped == "" && r.Asset.IPv4 != "" && matches[0].IP != "" && r.Asset.IPv4 != matches[0].IP {
				result = "unmatched"
				return nil
			}
			asset = matches[0].ID
			tag, e := tx.Exec(ctx, `UPDATE omnitrix.tenable_assets SET asset_id=$3 WHERE tenant=$1 AND external_id=$2
 AND NOT EXISTS(SELECT FROM omnitrix.tenable_assets WHERE tenant=$1 AND asset_id=$3)`, tenant, r.Asset.UUID, asset)
			if e != nil {
				return e
			}
			if tag.RowsAffected() != 1 {
				result = "unmatched"
				return nil
			}
			if e = audit(ctx, tx, tenant, "connector:tenable", "tenable.asset_matched", asset, map[string]any{"external_id": r.Asset.UUID, "explicit": mapped != ""}); e != nil {
				return e
			}
		}
		var finding string
		err = tx.QueryRow(ctx, `INSERT INTO omnitrix.tenable_findings AS t(tenant,external_id,plugin,port,protocol,observed,status)
 VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(tenant,external_id,plugin,port,protocol) DO UPDATE SET
 observed=excluded.observed,status=excluded.status WHERE excluded.observed>t.observed OR
 (excluded.observed=t.observed AND t.status='FIXED' AND excluded.status<>'FIXED')
 RETURNING coalesce(finding_id::text,'')`, tenant, r.Asset.UUID, r.Plugin.ID, port, protocol, at, r.State).Scan(&finding)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if finding == "" && fixed {
			return nil
		}
		title := string([]rune(r.Plugin.Name)[:min(200, len([]rune(r.Plugin.Name)))])
		ref := fmt.Sprintf("Tenable %d", r.Plugin.ID)
		component := fmt.Sprintf("%s/%d", protocol, port)
		if finding == "" {
			err = tx.QueryRow(ctx, `INSERT INTO omnitrix.findings(tenant,asset_id,reference,component,title,cvss,exploited,owner_name,due)
 SELECT tenant,id,$3,$4,$5,$6,false,owner_name,(now() AT TIME ZONE 'UTC')::date+30 FROM omnitrix.assets WHERE tenant=$1 AND id=$2
 ON CONFLICT DO NOTHING RETURNING id::text`, tenant, asset, ref, component, title, *score).Scan(&finding)
			if errors.Is(err, pgx.ErrNoRows) {
				return conflict
			}
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE omnitrix.tenable_findings SET finding_id=$6 WHERE tenant=$1 AND external_id=$2 AND plugin=$3 AND port=$4 AND protocol=$5`, tenant, r.Asset.UUID, r.Plugin.ID, port, protocol, finding)
			result = "created"
		} else {
			var previous, name string
			var prevScore float64
			var reviewed time.Time
			err = tx.QueryRow(ctx, `SELECT state,title,cvss,updated_at FROM omnitrix.findings WHERE tenant=$1 AND id=$2 FOR UPDATE`, tenant, finding).Scan(&previous, &name, &prevScore, &reviewed)
			if err != nil {
				return err
			}
			// Never let a delayed pre-review scan decide a pending fix.
			if previous == "review" && !at.After(reviewed) {
				return nil
			}
			state := previous
			switch {
			case fixed && previous != "verified":
				state = "verified"
				result = "verified"
			case !fixed && previous == "verified":
				state = "open"
				result = "reopened"
			case !fixed && previous == "review":
				state = "working"
				result = "failed_verification"
			case !fixed && (name != title || prevScore != *score):
				result = "updated"
			default:
				return nil
			}
			if fixed {
				title = name
				score = &prevScore
			}
			_, err = tx.Exec(ctx, `UPDATE omnitrix.findings SET state=$3,title=$4,cvss=$5,revision=revision+1,updated_at=now() WHERE tenant=$1 AND id=$2`, tenant, finding, state, title, *score)
		}
		if err != nil {
			return err
		}
		note := fmt.Sprintf("Tenable %s · %s · %s · %s", r.State, at.Format(time.RFC3339Nano), ref, component)
		_, err = tx.Exec(ctx, `INSERT INTO omnitrix.finding_history(tenant,finding_id,revision,actor,state,owner_name,due,note)
 SELECT tenant,id,revision,'connector:tenable',state,owner_name,due,$3 FROM omnitrix.findings WHERE tenant=$1 AND id=$2`, tenant, finding, note)
		if err != nil {
			return err
		}
		return audit(ctx, tx, tenant, "connector:tenable", "finding.tenable_"+result, finding, map[string]any{"source_asset": r.Asset.UUID, "observed": at, "state": r.State, "plugin": r.Plugin.ID, "port": port, "protocol": protocol})
	})
	if errors.Is(err, conflict) {
		return "conflict", nil
	}
	return result, err
}
