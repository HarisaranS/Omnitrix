-- Optional synthetic inventory for the local demo only. Run with psql.
BEGIN;
SET LOCAL ROLE omnitrix_app;
SET LOCAL omnitrix.tenant = 'local';
WITH examples(hostname,owner_name,criticality) AS (
 VALUES ('demo-payments.example.test','Payments operations','critical'),
        ('demo-support.example.test','Endpoint team','medium'),
        ('demo-portal.example.test','Web services','high')
), created AS (
 INSERT INTO omnitrix.assets(tenant,hostname,owner_name,criticality)
 SELECT 'local',e.* FROM examples e
 WHERE NOT EXISTS (SELECT FROM omnitrix.assets a WHERE a.tenant='local' AND lower(a.hostname)=e.hostname)
 RETURNING *
)
INSERT INTO omnitrix.audit(tenant,actor,action,resource,details)
SELECT tenant,'system:local-demo','asset.created',id::text,jsonb_build_object('demo',true,'hostname',hostname) FROM created;
COMMIT;
