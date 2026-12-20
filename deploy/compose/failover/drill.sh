#!/usr/bin/env bash
# Run from the repository root against a disposable failover-lab project.
set -euo pipefail
umask 077

config_dir=${1:?Provide the isolated failover configuration directory}
project=${2:?Provide the disposable Compose project name}
origin="http://127.0.0.1:${OMNITRIX_PORT:-8080}"
config_dir="$(cd "$config_dir" && pwd)"
scratch="$(mktemp -d)"
compose=(docker compose -f compose.yaml -f compose.failover.yaml --env-file "$config_dir/compose.env" -p "$project" --profile ha)
smoke=(python3 deploy/compose/smoke.py --origin "$origin" --credentials "$config_dir/credentials.json")
test_container=""
cleanup() {
    if [[ -n "$test_container" ]]; then
        docker stop "$test_container" >/dev/null 2>&1 || true
    fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT

primary="$("${compose[@]}" ps --status running -q db)"
[[ -n "$primary" ]] || { echo "The disposable primary is not running." >&2; exit 1; }
sync_ready="$("${compose[@]}" exec -T -u postgres db psql -XAt -d omnitrix -v ON_ERROR_STOP=1 -c \
    "SELECT NOT pg_is_in_recovery() AND EXISTS (SELECT FROM pg_stat_replication WHERE application_name='omnitrix_standby' AND state='streaming' AND sync_state='sync')")"
[[ "$sync_ready" == t ]] || { echo "The primary has no synchronous standby. Refusing the drill." >&2; exit 1; }
[[ "$("${compose[@]}" exec -T -u postgres db-standby psql -XAt -d omnitrix -v ON_ERROR_STOP=1 -c 'SELECT pg_is_in_recovery()')" == t ]] ||
    { echo "The destination is not a standby." >&2; exit 1; }

CGO_ENABLED=0 go test -c -o "$scratch/pilot.test" ./cmd/omnitrix
"${smoke[@]}" --expect-gateway gateway --save-state "$scratch/baseline.json"
"${compose[@]}" stop gateway
"${smoke[@]}" --expect-gateway gateway-standby --verify-state "$scratch/baseline.json"

# Use the same DSN as the deployed application. The test's signed provider is local to this container.
app_image="$(docker inspect -f '{{.Image}}' "$("${compose[@]}" ps -q app-standby)")"
test_container="$(docker run -d --network "${project}_storage" --user "$(id -u):$(id -g)" \
    -v "$scratch:/lab" -v "$config_dir/database-ha-url:/database-url:ro" \
    -e TMPDIR=/lab -e OMNITRIX_TEST_DATABASE_FILE=/database-url -e OMNITRIX_TEST_PROMOTION_BARRIER=/lab \
    --workdir /opt/omnitrix/cmd/omnitrix --entrypoint /lab/pilot.test "$app_image" -test.v -test.run '^TestPilotIdentityFlow$')"
for attempt in {1..80}; do
    [[ -f "$scratch/ready" ]] && break
    if [[ "$(docker inspect -f '{{.State.Running}}' "$test_container")" != true ]]; then
        docker logs "$test_container"
        exit 1
    fi
    sleep 1
done
[[ -f "$scratch/ready" ]] || { echo "OIDC fixture did not durably sign in before promotion." >&2; exit 1; }

# Put a persistent restart fence on the old data volume before stopping the server.
"${compose[@]}" exec -T db sh -eu -c 'touch "$PGDATA/.omnitrix-fenced"'
"${compose[@]}" stop db
[[ "$(docker inspect -f '{{.State.Running}}' "$primary")" == false ]] ||
    { echo "The old primary is still running. Refusing promotion." >&2; exit 1; }
"${compose[@]}" exec -T -u postgres db-standby sh -eu -c 'pg_ctl -D "$PGDATA" promote -w -t 30'
[[ "$("${compose[@]}" exec -T -u postgres db-standby psql -XAt -d omnitrix -v ON_ERROR_STOP=1 \
    -c 'SELECT NOT pg_is_in_recovery()')" == t ]] || { echo "Standby promotion was not confirmed." >&2; exit 1; }
touch "$scratch/promoted"
exit_code="$(docker wait "$test_container")"
docker logs "$test_container"
[[ "$exit_code" == 0 ]]

"${smoke[@]}" --expect-gateway gateway-standby --verify-state "$scratch/baseline.json"
echo "Verified gateway takeover and fenced PostgreSQL primary promotion."
