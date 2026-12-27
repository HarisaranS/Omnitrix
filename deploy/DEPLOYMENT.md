# Omnitrix deployment profiles

## Loopback evaluation

The root Compose bundle builds a non-root application image, provisions a private PostgreSQL database, applies the schema, and starts a Caddy gateway. The gateway publishes only on IPv4 loopback and authenticates generated local analyst and reviewer accounts. Use this profile with synthetic or approved local evidence. The browser can open the console at `http://127.0.0.1:8080`. Keep the local gateway on loopback because its authentication uses plain HTTP.

```sh
python3 deploy/compose/init-local.py
deploy/compose/local.sh up --build --wait
python3 deploy/compose/smoke.py
```

Install Python 3, Docker Compose, and Apache `htpasswd` first. The initializer keeps account passwords, the collector token, PostgreSQL credentials, proxy credentials, and app config in `.omnitrix-local`. It preserves an existing configuration. Set `OMNITRIX_PORT` to choose a different loopback port. Pass the matching `--origin` to the smoke test.

The database lives in a named volume. Ordinary shutdown preserves it.

```sh
deploy/compose/local.sh down
```

The migration job initializes an empty database and checks completed schemas on restart. Apply later migrations in sequence using the release documentation after backing up an existing database. Both small and managed deployments use the same application, tenant rules, and case workflows.

## Managed HTTPS deployment

Use `compose.production.yaml` as a separate Compose file. Its application connects to separately managed PostgreSQL, and Caddy serves the configured public hostname over TLS. Configure DNS, restrict database access to trusted networks, apply required database migrations, and register the exact OIDC callback `https://<hostname>/auth/callback`.

| Setting | Purpose |
| --- | --- |
| `OMNITRIX_HOST` | Public hostname |
| `OMNITRIX_OIDC_ISSUER` and `OMNITRIX_OIDC_CLIENT_ID` | Trusted issuer and confidential client identifier |
| `OMNITRIX_OIDC_SECRET_FILE` | File containing the OIDC client secret |
| `OMNITRIX_DATABASE_URL_FILE` | File containing the restricted PostgreSQL connection URL with certificate verification |
| `OMNITRIX_CONFIG_FILE` | Tenant members, collector digests, delegated access, and response and export permissions |
| `OMNITRIX_UID` and `OMNITRIX_GID` | Runtime UID and GID that can read only the intended secret files |
| `OMNITRIX_DB_CONNECTIONS` and `OMNITRIX_DETECTION_WORKERS` | Connection and worker counts matched to observed load |

Supply file paths through deployment configuration and keep the secret files outside version control. The server also accepts `DATABASE_URL_FILE`, `OMNITRIX_OIDC_CLIENT_SECRET_FILE`, and `OMNITRIX_PROXY_SECRET_FILE` directly. Use one source per credential.

```sh
docker compose -f compose.production.yaml up --build --wait
```

Install the Entra collector and AWS-backed audit exporter jobs using the pilot guide. That guide also covers the backup and restore drill. Configure every web replica with the same public origin and OIDC settings. The [HA profile](HA.md) shares sign-in and session state through PostgreSQL. The default `all` mode handles API requests, detection, and response expiry in one process. To separate processing, run the web service in `server` mode and scale the `workers` profile. Worker processes open no HTTP listener and receive only the database secret and tenant configuration. Budget aggregate connections across all replicas.

```sh
OMNITRIX_MODE=server docker compose -f compose.production.yaml --profile workers up --build --wait --scale worker=2
```
Validate live Entra consent, OIDC login, S3 version retention, failover behavior, and the intended workload before onboarding production data. [Pilot operations](PILOT.md) · [Worker sizing](GROWTH.md)

## Deployment checks

Run `omnitrix check` from the same image, working directory, account, secrets and network as the service. It runs configuration and rule parsing, PostgreSQL role, forced isolation, durability, writable primary and index checks. In API modes it also loads the console and configured identity and signing material, including OIDC discovery. It exits before activating or revoking keys, starting workers or binding a port. Unknown commands fail closed. Run it separately for each mode.

```sh
docker compose -f compose.production.yaml run --rm --no-deps app check
docker compose -f compose.production.yaml --profile workers run --rm --no-deps worker check
```

The JSON result lists capabilities loaded by this process. A false flag is allowed for optional services. Verify each capability required for the deployment. A successful check cannot establish that sign-in, external archive delivery, backups, failover, signer activation or ingestion have succeeded. Perform the [pilot](PILOT.md), [recovery](RELEASE-RECOVERY.md) and [multi-host](MULTI-HOST.md) drills before accepting traffic.

## Signed exports

For a loopback demo initialized in the default directory, run the following from the repository root with OpenSSL installed. The initializer refuses existing signing directories. Use the wrapper on subsequent restarts to keep the overlay enabled.

```sh
python3 deploy/compose/init-evidence.py
deploy/compose/local.sh run --rm --no-deps app check
deploy/compose/local.sh up -d --no-deps app
deploy/compose/local.sh exec -T app /usr/local/bin/omnitrix ready
```

The demo issuer is for testing only. Keep the private signing directory out of source control and restrict it to the operator. Distribute only the public keys over an authenticated independent channel. Back up key material securely before changing hosts. Losing a key can prevent signing or disrupt trust continuity.

For managed deployments, provision distinct Ed25519 PKCS #8 evidence and trust keys through the approved key custody process. Set `OMNITRIX_EVIDENCE_ISSUER` to your issuer and `OMNITRIX_EVIDENCE_SIGNING_KEY_FILE` and `OMNITRIX_EVIDENCE_TRUST_SIGNING_KEY_FILE` to the absolute host paths of the protected files. The container UID must be able to read them. Apply the overlay to both application replicas on every invocation. The worker receives neither key.

```sh
docker compose -f compose.production.yaml -f compose.evidence.yaml config -q
docker compose -f compose.production.yaml -f compose.evidence.yaml run --rm --no-deps app check
```

Confirm that both `evidence_signer_loaded` and `verifier_loaded` are true. Follow the existing audited rotation procedure for any subsequent key changes. Signed evidence does not replace [independent audit retention](PILOT.md#external-audit-retention).
