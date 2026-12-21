package main

const signinSequenceRuleID = "76423408-1fdb-4e83-91d5-b6ea5c107ba3"

// New successes and the first success after each newly processed failure are
// both evaluated, so a failure delivered late can complete the sequence.
const signinSequenceSQL = `WITH signins AS NOT MATERIALIZED (
	SELECT id,source,normalized->>'actor' AS actor,normalized->>'status_id' AS status,
		(normalized->>'time')::bigint AS at
	FROM omnitrix.events WHERE tenant=$1 AND normalized->>'class_uid'='3002'
		AND normalized->>'activity_id'='1' AND coalesce(normalized->>'actor','')<>''
), changed AS MATERIALIZED (
	SELECT * FROM signins WHERE id=ANY($2::uuid[])
), triggers AS (
	SELECT id,source,actor,at FROM changed WHERE status='1'
	UNION
	SELECT first_success.* FROM changed f CROSS JOIN LATERAL (
		SELECT s.id,s.source,s.actor,s.at FROM signins s
		WHERE s.source=f.source AND s.actor=f.actor AND s.status='1' AND s.at>f.at AND s.at<=f.at+600000
		ORDER BY s.at,s.id LIMIT 1
	) first_success WHERE f.status='2'
), ready AS MATERIALIZED (
	SELECT s.id, matches.ids FROM triggers s
	LEFT JOIN LATERAL (
		SELECT p.at FROM signins p WHERE p.source=s.source AND p.actor=s.actor AND p.status='1'
		AND p.at<s.at AND p.at>=s.at-600000 ORDER BY p.at DESC,p.id DESC LIMIT 1
	) previous ON true
	CROSS JOIN LATERAL (
		SELECT array_agg(id) AS ids FROM (
			SELECT f.id FROM signins f WHERE f.source=s.source AND f.actor=s.actor AND f.status='2'
			AND f.at>=s.at-600000 AND f.at<s.at AND (previous.at IS NULL OR f.at>previous.at)
			ORDER BY f.at DESC,f.id DESC LIMIT 5
		) failures
	) matches
	WHERE cardinality(matches.ids)=5
), opened AS (
	INSERT INTO omnitrix.alerts (tenant,event_id,rule_id,rule_version,title,severity)
	SELECT $1,id,$3,1,'Repeated failed sign-ins followed by success','high' FROM ready ORDER BY id
	ON CONFLICT (tenant,event_id,rule_id,rule_version) DO NOTHING RETURNING id,event_id
)
INSERT INTO omnitrix.alert_sequence_events (tenant,alert_id,event_id)
SELECT $1,o.id,unnest(r.ids) FROM opened o JOIN ready r ON r.id=o.event_id`

type sequenceEvent struct {
	ID       string `json:"id"`
	SourceID string `json:"source_event_id"`
	Time     int64  `json:"time"`
	Source   string `json:"source"`
}
