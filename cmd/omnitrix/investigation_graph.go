package main

import (
	"context"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
)

const (
	graphWindowMinutes = 15
	graphRelatedLimit  = 24
	graphCaseLinkLimit = 16
	graphAlertLimit    = 80
	graphIOCLimit      = 160
)

type graphNode struct {
	Key       string `json:"key"`
	Kind      string `json:"kind"`
	Label     string `json:"label"`
	Context   string `json:"context,omitempty"`
	RecordID  string `json:"record_id,omitempty"`
	EventTime int64  `json:"event_time,omitempty"`
}

type graphEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label"`
}

type investigationGraph struct {
	Root          string      `json:"root"`
	Nodes         []graphNode `json:"nodes"`
	Edges         []graphEdge `json:"edges"`
	WindowMinutes int         `json:"window_minutes"`
	Truncated     bool        `json:"truncated"`
}

type graphBuilder struct {
	investigationGraph
	nodes map[string]bool
	edges map[graphEdge]bool
}

func (b *graphBuilder) addNode(node graphNode) string {
	if !b.nodes[node.Key] {
		b.nodes[node.Key] = true
		b.Nodes = append(b.Nodes, node)
	}
	return node.Key
}

func (b *graphBuilder) connect(from, to, label string) {
	edge := graphEdge{From: from, To: to, Label: label}
	if !b.edges[edge] {
		b.edges[edge] = true
		b.Edges = append(b.Edges, edge)
	}
}

func (b *graphBuilder) record(kind, id, label, detail string) string {
	return b.addNode(graphNode{Key: kind + ":" + id, Kind: kind, Label: label, Context: detail, RecordID: id})
}

func (b *graphBuilder) event(entities entityIndex, event eventRow) {
	label := event.Event.Message
	if label == "" {
		label = event.SourceID
	}
	key := b.addNode(graphNode{Key: "event:" + event.ID, Kind: "event", RecordID: event.ID, Label: label, Context: event.Source + " · " + event.SourceID, EventTime: event.Event.Time})
	observe := func(alias entityAlias, node graphNode, relationship string) {
		observed := b.addNode(node)
		b.connect(observed, key, relationship)
		if entity := entities[alias]; entity.ID != "" {
			group := b.addNode(graphNode{Key: "entity:" + entity.ID, Kind: "entity", Label: entity.ID, Context: "Configured entity"})
			b.connect(group, observed, "Configured alias")
		}
	}
	if event.Event.Endpoint == nil && strings.TrimSpace(event.Event.Actor) != "" {
		actor := event.Event.Actor
		observe(entityAlias{Source: event.Source, Actor: actor}, graphNode{
			Key: "identity:" + event.Source + ":" + actor, Kind: "identity", Label: actor, Context: event.Source,
		}, "Actor recorded in event")
	}
	if endpoint := event.Event.Endpoint; endpoint != nil {
		providerTenant := strings.ToLower(endpoint.TenantID)
		for _, device := range endpoint.Devices {
			if device.ID == "" {
				continue
			}
			detail := event.Source
			if device.Name != "" {
				detail = device.Name + " · " + detail
			}
			observe(entityAlias{Source: event.Source, DeviceID: device.ID, ProviderTenant: providerTenant}, graphNode{
				Key: "device:" + event.Source + ":" + providerTenant + ":" + device.ID, Kind: "device", Label: device.ID,
				Context: detail,
			}, "Device observed in event")
		}
	}
}

const graphEventFields = `e.id::text,e.source,e.source_event_id,e.received_at,e.normalized,NULL::text`

func (s server) investigationGraph(kind string) func(http.ResponseWriter, *http.Request, session) {
	return func(w http.ResponseWriter, r *http.Request, p session) {
		ctx, id := r.Context(), r.PathValue("id")
		b := graphBuilder{
			investigationGraph: investigationGraph{Root: kind + ":" + id, WindowMinutes: graphWindowMinutes,
				Nodes: []graphNode{}, Edges: []graphEdge{}},
			nodes: map[string]bool{}, edges: map[graphEdge]bool{},
		}
		err := s.db.transactionOptions(ctx, p.Tenant, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='5s'"); err != nil {
				return err
			}
			seed, primaryAlert, err := graphSeed(ctx, tx, p.Tenant, kind, id)
			if err != nil {
				return err
			}
			entities, err := readEntityIndex(ctx, tx, p.Tenant, s.config.entities[p.Tenant])
			if err != nil {
				return err
			}
			b.event(entities, seed)
			eventIDs := []string{seed.ID}
			seenEvents := map[string]bool{seed.ID: true}
			addEvent := func(event eventRow) {
				if !seenEvents[event.ID] {
					b.event(entities, event)
					seenEvents[event.ID] = true
					eventIDs = append(eventIDs, event.ID)
				}
			}
			caseAlerts := []string{}
			if kind == "case" {
				links, err := readCaseEvidenceLinks(ctx, tx, p.Tenant, id, graphCaseLinkLimit+1)
				if err != nil {
					return err
				}
				b.Truncated = len(links) > graphCaseLinkLimit
				for _, link := range links[:min(len(links), graphCaseLinkLimit)] {
					addEvent(link.event)
					if link.alertID != nil {
						caseAlerts = append(caseAlerts, *link.alertID)
					} else if link.sequence {
						b.connect(b.Root, "event:"+link.event.ID, "Matched in case sequence")
					} else {
						b.connect(b.Root, "event:"+link.event.ID, "Event linked to case")
					}
				}
			}
			related, limited, err := entities.correlateEvents(ctx, tx, p.Tenant, seed, graphWindowMinutes, graphRelatedLimit)
			if err != nil {
				return err
			}
			b.Truncated = b.Truncated || limited
			for _, item := range related {
				addEvent(item)
			}
			if p.permits(alertsRead) {
				if err := b.addAlerts(ctx, tx, p, eventIDs, kind, id, primaryAlert, caseAlerts); err != nil {
					return err
				}
			}
			matches, err := readIOCMatches(ctx, tx, p.Tenant, eventIDs, graphIOCLimit+1)
			if err != nil {
				return err
			}
			b.Truncated = b.Truncated || len(matches) > graphIOCLimit
			for _, match := range matches[:min(len(matches), graphIOCLimit)] {
				key := b.addNode(graphNode{Key: "indicator:" + match.Kind + ":" + match.Value,
					Kind: "indicator", Label: match.Value, Context: match.Kind})
				b.connect(key, "event:"+match.EventID, "Indicator matched in event")
				if kind == "alert" && match.EventID == seed.ID {
					b.connect(key, b.Root, "Matched in alert evidence")
				}
			}
			return auditRead(ctx, tx, p, "investigation.graph_read", id, map[string]any{
				"kind": kind, "nodes": len(b.Nodes), "edges": len(b.Edges), "truncated": b.Truncated,
			})
		})
		if err != nil {
			dbError(w, err)
			return
		}
		reply(w, http.StatusOK, b.investigationGraph)
	}
}

func graphSeed(ctx context.Context, tx pgx.Tx, tenant, kind, id string) (eventRow, *string, error) {
	var event eventRow
	var alertID *string
	query := `SELECT ` + graphEventFields + `,NULL::text FROM omnitrix.events e WHERE e.tenant=$1 AND e.id=$2`
	switch kind {
	case "alert":
		query = `SELECT ` + graphEventFields + `,a.id::text FROM omnitrix.alerts a
			JOIN omnitrix.events e ON (e.tenant,e.id)=(a.tenant,a.event_id) WHERE a.tenant=$1 AND a.id=$2`
	case "case":
		query = `SELECT ` + graphEventFields + `,a.id::text FROM omnitrix.cases c
			JOIN omnitrix.alerts a ON (a.tenant,a.id)=(c.tenant,c.alert_id)
			JOIN omnitrix.events e ON (e.tenant,e.id)=(a.tenant,a.event_id) WHERE c.tenant=$1 AND c.id=$2`
	}
	err := tx.QueryRow(ctx, query, tenant, id).Scan(append(eventTargets(&event), &alertID)...)
	return event, alertID, err
}

type graphCaseLink struct {
	event    eventRow
	alertID  *string
	sequence bool
}

// Explicit links and immutable sequence matches share one evidence projection.
const caseEvidenceLinksSQL = `
	SELECT x.id,x.created_at,x.alert_id,coalesce(x.event_id,a.event_id) AS event_id,false AS sequence
	FROM omnitrix.case_activity x
	LEFT JOIN omnitrix.alerts a ON (a.tenant,a.id)=(x.tenant,x.alert_id)
	WHERE x.tenant=$1 AND x.case_id=$2 AND (x.alert_id IS NOT NULL OR x.event_id IS NOT NULL)
	UNION ALL
	SELECT m.id,a.created_at,NULL::uuid,m.event_id,true
	FROM (
		SELECT c.alert_id FROM omnitrix.cases c WHERE c.tenant=$1 AND c.id=$2
		UNION
		SELECT x.alert_id FROM omnitrix.case_activity x WHERE x.tenant=$1 AND x.case_id=$2 AND x.alert_id IS NOT NULL
	) linked
	JOIN omnitrix.alerts a ON a.tenant=$1 AND a.id=linked.alert_id
	JOIN omnitrix.alert_sequence_events m ON (m.tenant,m.alert_id)=(a.tenant,a.id)`

func readCaseEvidenceLinks(ctx context.Context, tx pgx.Tx, tenant, id string, limit int) ([]graphCaseLink, error) {
	rows, err := tx.Query(ctx, `SELECT `+graphEventFields+`,links.alert_id::text,links.sequence FROM (
		`+caseEvidenceLinksSQL+`
		ORDER BY sequence,created_at DESC,id DESC LIMIT $3
	) links JOIN omnitrix.events e ON e.tenant=$1 AND e.id=links.event_id
	ORDER BY links.sequence,links.created_at DESC,links.id DESC`, tenant, id, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (graphCaseLink, error) {
		var link graphCaseLink
		err := row.Scan(append(eventTargets(&link.event), &link.alertID, &link.sequence)...)
		return link, err
	})
}

func (b *graphBuilder) addAlerts(ctx context.Context, tx pgx.Tx, p session, events []string, kind, root string, primaryAlert *string, caseAlerts []string) error {
	rows, err := tx.Query(ctx, `SELECT a.id::text,a.event_id::text,a.title,a.severity,
		c.id::text,coalesce(lead.title,''),coalesce(c.status,''),
		coalesce(c.alert_id=a.id,false),a.id=ANY($6::uuid[])
		FROM (
			SELECT a.* FROM omnitrix.alerts a WHERE a.tenant=$1 AND a.event_id=ANY($2::uuid[])
			ORDER BY coalesce(a.id=$3::uuid,false) DESC,(a.id=ANY($6::uuid[])) DESC,a.created_at DESC,a.id DESC
			LIMIT $4
		) a
		LEFT JOIN omnitrix.cases c ON $5 AND c.tenant=a.tenant
			AND (c.alert_id=a.id OR c.id=a.triage_case_id)
		LEFT JOIN omnitrix.alerts lead ON (lead.tenant,lead.id)=(c.tenant,c.alert_id)
		ORDER BY coalesce(a.id=$3::uuid,false) DESC,(a.id=ANY($6::uuid[])) DESC,a.created_at DESC,a.id DESC,c.id`,
		p.Tenant, events, primaryAlert, graphAlertLimit+1, p.permits(casesRead), caseAlerts)
	if err != nil {
		return err
	}
	defer rows.Close()
	for n := 0; rows.Next(); n++ {
		if n == graphAlertLimit {
			b.Truncated = true
			break
		}
		var id, eventID, title, severity, caseTitle, caseStatus string
		var caseID *string
		var opening, explicit bool
		if err := rows.Scan(&id, &eventID, &title, &severity, &caseID, &caseTitle, &caseStatus, &opening, &explicit); err != nil {
			return err
		}
		alert := b.record("alert", id, title, severity)
		b.connect("event:"+eventID, alert, "Triggered alert")
		if caseID != nil {
			caseKey := b.record("case", *caseID, caseTitle, caseStatus)
			label := "Grouped into case"
			if opening {
				label = "Opened case"
			}
			b.connect(alert, caseKey, label)
		}
		if kind == "case" && explicit && (caseID == nil || *caseID != root) {
			b.connect(alert, b.Root, "Alert linked to case")
		}
	}
	return rows.Err()
}
