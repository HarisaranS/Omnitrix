# Omnitrix deployment profiles

## Loopback evaluation

The root Compose bundle builds a non-root application image, provisions a private PostgreSQL database, applies the schema, and starts a Caddy gateway. The gateway publishes only on IPv4 loopback and authenticates generated local analyst and reviewer accounts. Use this profile with synthetic or approved local evidence. The browser can open the console at `http://127.0.0.1:8080`. Keep the local gateway on loopback because its authentication uses plain HTTP.

```sh
python3 deploy/compose/init-local.py
docker compose --env-file .omnitrix-local/compose.env up --build --wait
python3 deploy/compose/smoke.py
```

Install Python 3, Docker Compose, and Apache `htpasswd` first. The initializer keeps account passwords, the collector token, PostgreSQL credentials, proxy credentials, and app config in `.omnitrix-local`. It preserves an existing configuration. Set `OMNITRIX_PORT` to choose a different loopback port. Pass the matching `--origin` to the smoke test.

The database lives in a named volume. Ordinary shutdown preserves it.

```sh
docker compose --env-file .omnitrix-local/compose.env down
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
