package main

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const sourcePageSize = 50

type sourceHealth struct {
	Provider       string     `json:"provider,omitempty"`
	Source         string     `json:"source"`
	Status         string     `json:"status"`
	StaleMinutes   int        `json:"stale_after_minutes"`
	RunState       *string    `json:"run_state,omitempty"`
	ErrorCode      *string    `json:"error_code,omitempty"`
	Attempt        *int       `json:"attempt,omitempty"`
	ReportedAt     *time.Time `json:"reported_at,omitempty"`
	LastSuccessAt  *time.Time `json:"last_success_at,omitempty"`
	LagSeconds     *float64   `json:"ingestion_lag_seconds,omitempty"`
	MissingSince   *time.Time `json:"missing_since,omitempty"`
	LastReceivedAt *time.Time `json:"last_received_at,omitempty"`
}

type fleetOverview struct {
	Total    int `json:"total"`
	Recent   int `json:"recent"`
	Waiting  int `json:"waiting"`
	Stale    int `json:"stale"`
	Errors   int `json:"errors"`
	Retrying int `json:"retrying"`
}
type operationsStatus struct {
	Fleet           *fleetOverview `json:"fleet,omitempty"`
	CheckedAt       time.Time      `json:"checked_at"`
	Pending         int            `json:"pending"`
	MissingSources  int            `json:"missing_sources"`
	Capacity        int            `json:"capacity"`
	OldestPendingAt *time.Time     `json:"oldest_pending_at,omitempty"`
	Sources         []sourceHealth `json:"sources"`
	Next            string         `json:"next,omitempty"`
}

func (s server) operations(w http.ResponseWriter, r *http.Request, p session) {
	s.readOperations(w, r, p, false)
}

func (s server) connections(w http.ResponseWriter, r *http.Request, p session) {
	s.readOperations(w, r, p, true)
}

func (s server) readOperations(w http.ResponseWriter, r *http.Request, p session, connections bool) {
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	state := r.URL.Query().Get("state")
	limit := sourcePageSize
	rawLimit := r.URL.Query().Get("limit")
	filterSources := connections || query != "" || state != "" || rawLimit != ""
	if filterSources && (len(query) > 160 || !slices.Contains([]string{"", "attention", "recent", "waiting", "stale", "retrying", "error"}, state)) {
		problem(w, 400, "Invalid connector filter.")
		return
	}
	if rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 1 || n > sourcePageSize {
			problem(w, http.StatusBadRequest, "Choose between 1 and 50 sources per page.")
			return
		}
		limit = n
	}
	after := r.URL.Query().Get("after")
	overview := !connections && r.URL.Query().Get("overview") == "1"
	if (overview && filterSources) || (after != "" && (overview || !identifier.MatchString(after))) {
		problem(w, http.StatusBadRequest, "Invalid source cursor.")
		return
	}
	result := operationsStatus{Capacity: backlogLimit, Sources: []sourceHealth{}}
	ctx := r.Context()
	err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		policies, err := s.sourcePolicies(ctx, tx, p.Tenant)
		if err != nil {
			return err
		}
		start := sort.Search(len(policies), func(i int) bool { return policies[i].Source > after })
		end := min(start+sourcePageSize, len(policies))
		if overview || filterSources {
			start = 0
			end = len(policies)
			result.Fleet = &fleetOverview{Total: end}
		} else if end < len(policies) {
			result.Next = policies[end-1].Source
		}
		sources := make([]string, 0, end-start)
		for _, policy := range policies[start:end] {
			sources = append(sources, policy.Source)
		}
		if connections {
			err = tx.QueryRow(ctx, "SELECT transaction_timestamp()").Scan(&result.CheckedAt)
		} else {
			err = tx.QueryRow(ctx, `SELECT transaction_timestamp(), count(*), min(received_at),
			(SELECT count(*) FROM omnitrix.source_watch WHERE tenant=$1 AND missing_since IS NOT NULL)
			FROM (SELECT received_at FROM omnitrix.events WHERE tenant=$1 AND processed_at IS NULL
				ORDER BY received_at,id LIMIT $2) AS pending`, p.Tenant, backlogLimit+1).
				Scan(&result.CheckedAt, &result.Pending, &result.OldestPendingAt, &result.MissingSources)
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT latest.received_at, health.state, health.error_code, health.attempt, health.reported_at, health.last_success_at, latest.lag, watch.missing_since
			FROM unnest($2::text[]) WITH ORDINALITY AS configured(source,pos)
			LEFT JOIN LATERAL (
				SELECT received_at, extract(epoch FROM received_at)::double precision - (normalized->>'time')::double precision/1000 AS lag
				FROM omnitrix.events WHERE tenant=$1 AND source=configured.source AND NOT was_replayed
				ORDER BY received_at DESC,id DESC LIMIT 1
			) AS latest ON true
			LEFT JOIN omnitrix.collector_health AS health ON health.tenant=$1 AND health.source=configured.source
			LEFT JOIN omnitrix.source_watch AS watch ON watch.tenant=$1 AND watch.source=configured.source
			ORDER BY configured.pos`, p.Tenant, sources)
		if err != nil {
			return err
		}
		defer rows.Close()
		for i := start; rows.Next(); i++ {
			policy := policies[i]
			item := sourceHealth{Source: policy.Source, StaleMinutes: policy.StaleMinutes, Status: "waiting"}
			if err := rows.Scan(&item.LastReceivedAt, &item.RunState, &item.ErrorCode, &item.Attempt, &item.ReportedAt, &item.LastSuccessAt, &item.LagSeconds, &item.MissingSince); err != nil {
				return err
			}
			if item.LastReceivedAt != nil {
				item.Status = "recent"
				if result.CheckedAt.Sub(*item.LastReceivedAt) >= time.Duration(item.StaleMinutes)*time.Minute {
					item.Status = "stale"
				}
			}
			if fleet := result.Fleet; fleet != nil {
				switch item.Status {
				case "recent":
					fleet.Recent++
				case "stale":
					fleet.Stale++
				default:
					fleet.Waiting++
				}
				if item.RunState != nil {
					switch *item.RunState {
					case "error":
						fleet.Errors++
					case "retrying":
						fleet.Retrying++
					}
				}
			}
			if filterSources {
				item.Provider = policy.providerLabel()
				if item.Source <= after || !strings.Contains(strings.ToLower(item.Source+" "+item.Provider), query) {
					continue
				}
				switch state {
				case "":
				case "attention":
					if healthRank(item) > 2 {
						continue
					}
				case "retrying", "error":
					if item.RunState == nil || *item.RunState != state {
						continue
					}
				default:
					if item.Status != state {
						continue
					}
				}
				if len(result.Sources) == limit {
					result.Next = result.Sources[limit-1].Source
					continue
				}
			}
			result.Sources = append(result.Sources, item)
		}
		return rows.Err()
	})
	if err != nil {
		dbError(w, err)
		return
	}
	if overview {
		sort.SliceStable(result.Sources, func(i, j int) bool { return healthRank(result.Sources[i]) < healthRank(result.Sources[j]) })
		result.Sources = result.Sources[:min(5, len(result.Sources))]
	}
	reply(w, http.StatusOK, result)
}

func (s server) sourcePolicies(ctx context.Context, tx pgx.Tx, tenant string) ([]sourcePolicy, error) {
	policies := slices.Clone(s.config.sources[tenant])
	if len(s.config.setupAdmins[tenant]) > 0 {
		rows, err := tx.Query(ctx, `SELECT source,stale_minutes,provider FROM omnitrix.setup_collectors
			WHERE tenant=$1 AND credential_digest IS NOT NULL AND provider<>'misp'`, tenant)
		if err != nil {
			return nil, err
		}
		known := make(map[string]bool, len(policies))
		for _, policy := range policies {
			known[policy.Source] = true
		}
		for rows.Next() {
			var managed sourcePolicy
			if err := rows.Scan(&managed.Source, &managed.StaleMinutes, &managed.Provider); err != nil {
				rows.Close()
				return nil, err
			}
			if !known[managed.Source] {
				known[managed.Source] = true
				policies = append(policies, managed)
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		slices.SortFunc(policies, func(a, b sourcePolicy) int { return strings.Compare(a.Source, b.Source) })
	}
	return policies, nil
}

func healthRank(item sourceHealth) int {
	if item.RunState != nil && *item.RunState == "error" {
		return 0
	}
	if item.MissingSince != nil || item.Status == "stale" {
		return 1
	}
	if item.RunState != nil && *item.RunState == "retrying" {
		return 2
	}
	if item.Status == "waiting" {
		return 3
	}
	return 4
}

// Return display names only. Provider bindings and credential references are private.
func (p sourcePolicy) providerLabel() string {
	switch {
	case p.Provider == "entra":
		return "Microsoft Entra"
	case p.Provider == "cloudtrail":
		return "AWS CloudTrail"
	case p.Provider == "webhook":
		return "Webhook"
	case p.DefenderTenant != "" || p.Provider == "defender":
		return "Microsoft Defender for Endpoint"
	case p.M365Tenant != "":
		return "Microsoft 365"
	case p.WorkspaceCustomer != "":
		return "Google Workspace"
	case p.OktaOrg != "":
		return "Okta"
	case p.SentinelWorkspace != "":
		return "Microsoft Sentinel"
	case p.FalconCID != "":
		return "CrowdStrike Falcon"
	case p.SentinelOneAccount != "" || p.SentinelOneCloudSite != "":
		return "SentinelOne"
	case p.CortexXDRHost != "":
		return "Cortex XDR"
	case p.CortexXSOARHost != "":
		return "Cortex XSOAR"
	case p.VisionOneAccount != "" || p.VisionOneOATCustomer != "":
		return "Trend Micro Vision One"
	case p.QRadarAccount != "":
		return "IBM QRadar"
	case p.QRadarSOARAccount != "":
		return "IBM QRadar SOAR"
	case p.ServiceNowSIRAccount != "":
		return "ServiceNow SIR"
	case p.SplunkSOARAccount != "":
		return "Splunk SOAR"
	default:
		return "API collector"
	}
}
