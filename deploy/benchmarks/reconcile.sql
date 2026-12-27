-- Independent offline count against the disposable fixture database.
SET statement_timeout='30min';
SET enable_nestloop=off;
SELECT e.source,count(*) AS stored,count(DISTINCT e.source_event_id) AS ids,
 count(a.id) AS alerts,count(DISTINCT a.event_id) AS anchors,
 count(*) FILTER (WHERE (e.signin_outcome='2') IS DISTINCT FROM (a.id IS NOT NULL)) AS mismatches
FROM omnitrix.events e LEFT JOIN omnitrix.alerts a ON (a.tenant,a.event_id)=(e.tenant,e.id)
WHERE e.source_event_id<>'seed-0-0' GROUP BY e.source ORDER BY e.source;
SELECT sum(accepted_events) AS metered FROM omnitrix.tenant_ingestion_daily \gset
\echo metered_including_seed :metered
SELECT count(*) AS events, count(DISTINCT source_event_id) AS unique_ids,
       count(*) FILTER (WHERE processed_at IS NULL) AS unprocessed,
       count(*) FILTER (WHERE NOT behavior_checked) AS unchecked,
       count(*) FILTER (WHERE entity_actor IS DISTINCT FROM normalized->>'actor'
       OR event_ms IS DISTINCT FROM (normalized->>'time')::bigint
       OR signin_outcome IS DISTINCT FROM normalized->>'status_id') AS lookup_errors
FROM omnitrix.events WHERE source_event_id<>'seed-0-0' \gset
SELECT count(*) AS alerts, count(DISTINCT event_id) AS anchors,
       count(*) FILTER (WHERE severity<>'high' OR rule_id<>'819439c8-8be0-4d61-8616-b305f7215ab2'
       OR rule_version<>1 OR e.signin_outcome<>'2') AS wrong_alerts
FROM omnitrix.alerts a JOIN omnitrix.events e ON (e.tenant,e.id)=(a.tenant,a.event_id)
WHERE e.source_event_id<>'seed-0-0' \gset
SELECT count(*) AS closed, count(*) FILTER (WHERE revision<>3) AS wrong_revisions
FROM omnitrix.cases WHERE status='confirmed' \gset
\echo events :events distinct :unique_ids unprocessed :unprocessed unchecked :unchecked lookup_errors :lookup_errors
\echo alerts :alerts distinct_anchors :anchors wrong_alerts :wrong_alerts
\echo confirmed_cases :closed wrong_revisions :wrong_revisions
SELECT :metered=:expected+1 AND :events=:expected AND :events=:unique_ids AND :unprocessed=0 AND :unchecked=0
 AND :lookup_errors=0 AND :alerts=:expected/10 AND :alerts=:anchors AND :wrong_alerts=0
 AND :closed>0 AND :wrong_revisions=0 AS ok \gset
\if :ok
\echo RECONCILED
\else
\echo RECONCILIATION_FAILED
\quit
\endif
