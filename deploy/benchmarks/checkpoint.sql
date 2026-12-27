-- Sample up to 15,000 settled receipts, excluding the in-flight tail.
-- Only for the isolated multi24 cluster. Supply the exclusive end via -v end=...
BEGIN READ ONLY;
SET LOCAL statement_timeout='90s';
SET LOCAL work_mem='16MB';
WITH expected AS (
 SELECT 'soak-'||(n/100)||'-'||(n%100) AS receipt,
 (ARRAY['entra','okta','google-workspace','windows-security','linux-journald'])[1+(n/100)%5] AS source,
 n%10=0 AS matched
 FROM generate_series(greatest(0,:end-15000),:end-1) n
)
SELECT x.source,count(e.id) AS stored,count(a.id) AS alerts,
 count(a.id)-count(DISTINCT a.event_id) AS duplicates,
 count(*) FILTER (WHERE e.id IS NULL OR e.processed_at IS NULL OR NOT e.behavior_checked
 OR x.matched<>(a.id IS NOT NULL) OR (a.id IS NOT NULL AND
 (a.rule_id<>'819439c8-8be0-4d61-8616-b305f7215ab2' OR a.rule_version<>1 OR a.severity<>'high'))) AS errors
FROM expected x LEFT JOIN omnitrix.events e ON e.tenant=(SELECT tenant FROM omnitrix.events LIMIT 1)
 AND e.source=x.source AND e.source_event_id=x.receipt
LEFT JOIN omnitrix.alerts a ON (a.tenant,a.event_id)=(e.tenant,e.id)
GROUP BY x.source ORDER BY x.source;
ROLLBACK;
