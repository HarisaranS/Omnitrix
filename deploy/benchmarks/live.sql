BEGIN READ ONLY;
SET LOCAL statement_timeout='20s';
WITH expected AS (
 SELECT 'soak-'||(n/100)||'-'||(n%100) AS receipt,
 (ARRAY['entra','okta','google-workspace','windows-security','linux-journald'])[1+(n/100)%5] AS source,
 n%10=0 AS matched
 FROM generate_series(greatest(0,:end-15000),:end-1) n
), rows AS (
 SELECT x.source, count(DISTINCT x.receipt) AS expected,
 count(DISTINCT e.id) AS stored, count(a.id) AS alerts,
 count(a.id)-count(DISTINCT a.event_id) AS duplicates,
 count(*) FILTER (WHERE e.id IS NULL) AS missing,
 count(*) FILTER (WHERE e.id IS NOT NULL AND e.processed_at IS NULL) AS pending,
 count(*) FILTER (WHERE e.processed_at IS NOT NULL AND
 (x.matched<>(a.id IS NOT NULL) OR (a.id IS NOT NULL AND
 (a.rule_id<>'819439c8-8be0-4d61-8616-b305f7215ab2' OR a.rule_version<>1 OR a.severity<>'high')))) AS mismatches,
 round((percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch FROM a.created_at-e.received_at))*1000)::numeric) AS lag
 FROM expected x LEFT JOIN omnitrix.events e ON e.tenant=(SELECT tenant FROM omnitrix.events LIMIT 1)
 AND e.source=x.source AND e.source_event_id=x.receipt
 LEFT JOIN omnitrix.alerts a ON (a.tenant,a.event_id)=(e.tenant,e.id)
 GROUP BY x.source ORDER BY x.source
)
SELECT json_agg(rows) FROM rows;
ROLLBACK;
