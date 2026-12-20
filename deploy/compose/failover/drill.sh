#!/usr/bin/env bash
# Run from the repository root against a disposable failover-lab project.
set -euo pipefail
export CGO_ENABLED=0
umask 077

config_dir=${1:?Provide the isolated failover configuration directory}
project=${2:?Provide the disposable Compose project name}
origin="http://127.0.0.1:${OMNITRIX_PORT:-8080}"
config_dir="$(cd "$config_dir" && pwd)"
scratch="$(mktemp -d)"
compose=(docker compose -f compose.yaml -f compose.failover.yaml --env-file "$config_dir/compose.env" -p "$project" --profile ha)
smoke=(python3 deploy/compose/smoke.py --origin "$origin" --credentials "$config_dir/credentials.json")
test_container=""
controller=""
cleanup() {
    if [[ -n "$controller" ]]; then kill "$controller" 2>/dev/null || true; wait "$controller" 2>/dev/null || true; fi
    if [[ -n "$test_container" ]]; then
        docker rm -f "$test_container" >/dev/null 2>&1 || true
    fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT
[[ ! -e "$config_dir/current-primary" && ! -e "$config_dir/failover-armed" ]] ||
    { echo "Use a fresh disposable project." >&2; exit 1; }

CGO_ENABLED=0 go test -c -o "$scratch/pilot.test" ./cmd/omnitrix
"${smoke[@]}" --expect-gateway gateway --save-state "$scratch/baseline.json"
"${compose[@]}" stop gateway
"${smoke[@]}" --expect-gateway gateway-standby --verify-state "$scratch/baseline.json"

bash deploy/compose/failover/controller.sh "$config_dir" "$project" &
controller=$!
for attempt in {1..40}; do
    [[ -f "$config_dir/failover-armed" ]] && break
    kill -0 "$controller"
    sleep 1
done
[[ -f "$config_dir/failover-armed" ]]

# Use the deployment DSN. A fresh signed OIDC session spans each outage.
app_image="$(docker inspect -f '{{.Image}}' "$("${compose[@]}" ps -q app-standby)")"
primary=db
standby=db-standby
for cycle in 1 2; do
    barrier="$scratch/cycle-$cycle"
    mkdir "$barrier"
    test_container="$(docker run -d --network "${project}_storage" --user "$(id -u):$(id -g)" \
        -v "$scratch/pilot.test:/pilot.test:ro" -v "$barrier:/lab" -v "$config_dir/database-ha-url:/database-url:ro" \
        -e TMPDIR=/lab -e OMNITRIX_TEST_DATABASE_FILE=/database-url -e OMNITRIX_TEST_PROMOTION_BARRIER=/lab \
        --workdir /opt/omnitrix/cmd/omnitrix --entrypoint /pilot.test "$app_image" -test.v -test.run '^TestPilotIdentityFlow$')"
    for attempt in {1..60}; do
        [[ -f "$barrier/ready" ]] && break
        if [[ "$(docker inspect -f '{{.State.Running}}' "$test_container")" != true ]]; then
            docker logs "$test_container"
            exit 1
        fi
        sleep 1
    done
    [[ -f "$barrier/ready" ]]
    "${compose[@]}" stop "$primary"
    for attempt in {1..75}; do
        if [[ -f "$config_dir/current-primary" && "$(cat "$config_dir/current-primary")" == "$standby" && "$(cat "$config_dir/failover-armed")" == "$standby" ]]; then break; fi
        kill -0 "$controller"
        sleep 1
    done
    [[ -f "$config_dir/current-primary" && "$(cat "$config_dir/current-primary")" == "$standby" && "$(cat "$config_dir/failover-armed")" == "$standby" ]]
    [[ "$("${compose[@]}" exec -T -u postgres "$primary" psql -XAt -d omnitrix -c 'SELECT pg_is_in_recovery()')" == t ]]
    [[ "$("${compose[@]}" exec -T -u postgres "$standby" psql -XAt -d omnitrix -c         "SELECT NOT pg_is_in_recovery() AND EXISTS (SELECT FROM pg_stat_replication WHERE state='streaming' AND sync_state='sync')")" == t ]]
    touch "$barrier/promoted"
    exit_code="$(docker wait "$test_container")"
    docker logs "$test_container"
    [[ "$exit_code" == 0 ]]
    docker rm "$test_container" >/dev/null
    test_container=""
    "${smoke[@]}" --expect-gateway gateway-standby --verify-state "$scratch/baseline.json" --save-state "$scratch/baseline.json"
    echo "Cycle $cycle passed with $standby writable and $primary in synchronous recovery."
    previous=$primary
    primary=$standby
    standby=$previous
done
