-- Apply with psql as the maintenance role, without an outer transaction.
BEGIN;
SET LOCAL lock_timeout='5s';
DO $$ BEGIN
 IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls)) THEN
  RAISE EXCEPTION 'Device backfill requires a maintenance administrator';
 END IF;
END $$;
CREATE TABLE IF NOT EXISTS omnitrix.devices (
 tenant text NOT NULL, id uuid NOT NULL DEFAULT gen_random_uuid(),
 source text NOT NULL, provider text NOT NULL, identity_key text NOT NULL,
 hostname text NOT NULL, platform text NOT NULL,
 first_seen timestamptz NOT NULL, last_seen timestamptz NOT NULL,
 received_at timestamptz NOT NULL, latest_event uuid NOT NULL,
 observations bigint NOT NULL DEFAULT 1,
 asset_id uuid,
 PRIMARY KEY (tenant,id), UNIQUE (tenant,source,provider,identity_key),
 UNIQUE (tenant,asset_id), FOREIGN KEY (tenant,asset_id) REFERENCES omnitrix.assets(tenant,id)
);
CREATE INDEX IF NOT EXISTS unmanaged_devices ON omnitrix.devices(tenant,id) WHERE asset_id IS NULL;
CREATE INDEX IF NOT EXISTS device_review ON omnitrix.devices(tenant,latest_event);
-- The observation ledger follows hot-event retention. Inventory survives expiration.
CREATE TABLE IF NOT EXISTS omnitrix.device_observations (
 tenant text NOT NULL, event_id uuid NOT NULL, identity_key text NOT NULL,
 PRIMARY KEY (tenant,event_id,identity_key),
 FOREIGN KEY (tenant,event_id) REFERENCES omnitrix.events(tenant,id) ON DELETE CASCADE
);
DO $$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['devices','device_observations'] LOOP
  EXECUTE format('ALTER TABLE omnitrix.%I ENABLE ROW LEVEL SECURITY',tab);
  EXECUTE format('ALTER TABLE omnitrix.%I FORCE ROW LEVEL SECURITY',tab);
  EXECUTE format('DROP POLICY IF EXISTS tenant_scope ON omnitrix.%I',tab);
  EXECUTE format('CREATE POLICY tenant_scope ON omnitrix.%I USING (tenant = nullif(current_setting(''omnitrix.tenant'',true),''''))',tab);
 END LOOP;
END $$;
GRANT SELECT, INSERT ON omnitrix.devices,omnitrix.device_observations TO omnitrix_app;
GRANT UPDATE(hostname,platform,first_seen,last_seen,received_at,latest_event,observations,asset_id) ON omnitrix.devices TO omnitrix_app;

CREATE OR REPLACE FUNCTION omnitrix.observe_devices(e omnitrix.events) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE
 device record;
 seen timestamptz := coalesce(to_timestamp(e.event_ms/1000.0),e.received_at);
 provider_id text := lower(coalesce(e.normalized #>> '{endpoint,provider_tenant_id}',''));
BEGIN
 IF e.source='onboarding-test' OR jsonb_typeof(e.normalized #> '{endpoint,devices}') IS DISTINCT FROM 'array' THEN RETURN; END IF;
 FOR device IN
  WITH names AS (
   SELECT btrim(d->>'name') AS host, nullif(btrim(d->>'id'),'') AS external_id,
          coalesce(btrim(d->>'platform'),'') AS platform
   FROM jsonb_array_elements(e.normalized #> '{endpoint,devices}') d
  ), keyed AS (
   SELECT *,coalesce('id:'||external_id,'host:'||lower(nullif(host,''))) AS k FROM names
  )
  SELECT DISTINCT ON(k) k,host,platform FROM keyed
  WHERE k IS NOT NULL AND octet_length(k)<=512 AND octet_length(provider_id)<=256
    AND k !~ '[[:cntrl:]]' AND coalesce(host,'') !~ '[[:cntrl:]]' AND octet_length(coalesce(host,''))<=253
  ORDER BY k,host DESC NULLS LAST,platform DESC
 LOOP
  INSERT INTO omnitrix.device_observations VALUES(e.tenant,e.id,device.k) ON CONFLICT DO NOTHING;
  IF NOT FOUND THEN CONTINUE; END IF;
  INSERT INTO omnitrix.devices AS old
   (tenant,source,provider,identity_key,hostname,platform,first_seen,last_seen,received_at,latest_event)
  VALUES (e.tenant,e.source,provider_id,device.k,coalesce(device.host,''),device.platform,seen,seen,e.received_at,e.id)
  ON CONFLICT (tenant,source,provider,identity_key) DO UPDATE SET
   observations=old.observations+1,first_seen=least(old.first_seen,excluded.first_seen),
   last_seen=greatest(old.last_seen,excluded.last_seen),
   (hostname,platform,received_at,latest_event) = (
    SELECT CASE WHEN newer THEN coalesce(nullif(excluded.hostname,''),old.hostname) ELSE old.hostname END,
           CASE WHEN newer THEN coalesce(nullif(excluded.platform,''),old.platform) ELSE old.platform END,
           CASE WHEN newer THEN excluded.received_at ELSE old.received_at END,
           CASE WHEN newer THEN excluded.latest_event ELSE old.latest_event END
    FROM (SELECT (excluded.last_seen,excluded.received_at,excluded.latest_event) >
                 (old.last_seen,old.received_at,old.latest_event) AS newer) cmp
   );
 END LOOP;
END $$;
REVOKE ALL ON FUNCTION omnitrix.observe_devices(omnitrix.events) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION omnitrix.observe_devices(omnitrix.events) TO omnitrix_app;
CREATE OR REPLACE FUNCTION omnitrix.discover_endpoint() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 PERFORM omnitrix.observe_devices(NEW);
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER discover_endpoint AFTER INSERT ON omnitrix.events
 FOR EACH ROW WHEN (NEW.normalized ? 'endpoint') EXECUTE FUNCTION omnitrix.discover_endpoint();
COMMIT;

-- Bounded, restartable backfill. New events are already covered by the trigger.
DO $$
DECLARE
 t text := ''; cursor_id uuid := '00000000-0000-0000-0000-000000000000';
 e omnitrix.events; n integer;
BEGIN
 LOOP
  n:=0;
  FOR e IN SELECT * FROM omnitrix.events
    WHERE (tenant,id)>(t,cursor_id) AND normalized ? 'endpoint'
    ORDER BY tenant,id LIMIT 500 FOR KEY SHARE
  LOOP
   PERFORM omnitrix.observe_devices(e);
   t:=e.tenant; cursor_id:=e.id; n:=n+1;
  END LOOP;
  COMMIT;
  EXIT WHEN n<500;
 END LOOP;
END $$;

-- Preserve prior approvals only where the audited event, hostname and retained
-- evidence link resolve to one device and one asset. Never infer from name alone.
WITH matches AS (
 SELECT DISTINCT a.tenant,a.id AS asset,d.id AS device
 FROM omnitrix.audit log
 JOIN omnitrix.assets a ON a.tenant=log.tenant AND a.id::text=log.resource
 JOIN omnitrix.asset_events l ON (l.tenant,l.asset_id)=(a.tenant,a.id)
 JOIN omnitrix.events e ON (e.tenant,e.id)=(l.tenant,l.event_id)
 CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(e.normalized #> '{endpoint,devices}')='array'
    THEN e.normalized #> '{endpoint,devices}' ELSE '[]'::jsonb END) item
 JOIN omnitrix.devices d ON d.tenant=e.tenant AND d.source=e.source
   AND d.provider=lower(coalesce(e.normalized #>> '{endpoint,provider_tenant_id}',''))
   AND d.identity_key=coalesce('id:'||nullif(btrim(item->>'id'),''),'host:'||lower(btrim(item->>'name')))
 WHERE log.action='asset.created' AND NOT log.details ? 'device_id'
  AND e.id::text=log.details->>'discovery_event_id'
  AND btrim(item->>'name')=log.details #>> '{after,hostname}'
), ranked AS (
 SELECT *,count(*) OVER(PARTITION BY tenant,asset) AS device_count,
          count(*) OVER(PARTITION BY tenant,device) AS asset_count FROM matches
)
UPDATE omnitrix.devices d SET asset_id=r.asset FROM ranked r
 WHERE (d.tenant,d.id)=(r.tenant,r.device) AND d.asset_id IS NULL
 AND r.device_count=1 AND r.asset_count=1
 AND NOT EXISTS (SELECT FROM omnitrix.devices other WHERE other.tenant=d.tenant AND other.asset_id=r.asset);
