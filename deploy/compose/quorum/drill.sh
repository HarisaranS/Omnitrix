#!/usr/bin/env bash
# Run against a fresh, disposable Compose project only.
set -euo pipefail
umask 077
config="$(cd "${1:?configuration directory required}" && pwd)"
project="${2:?disposable project required}"
origin="http://127.0.0.1:${OMNITRIX_PORT:-8080}"
compose=(docker compose -f compose.yaml -f compose.quorum.yaml --env-file "$config/compose.env" -p "$project" --profile ha)
smoke=(python3 deploy/compose/smoke.py --origin "$origin" --credentials "$config/credentials.json")
scratch="$(mktemp -d)"
test_container=""
isolated=""
cleanup() {
    if [[ -n "$isolated" ]]; then docker network connect --alias "$isolated" "${project}_quorum" "$("${compose[@]}" ps -q "$isolated")" || true; fi
    if [[ -n "$test_container" ]]; then docker rm -f "$test_container" >/dev/null 2>&1 || true; fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT
sql() {
    timeout 3 "${compose[@]}" exec -T -u postgres "$1" psql -XAt -d postgres -v ON_ERROR_STOP=1 -c "$2" 2>/dev/null
}
writable="SELECT NOT pg_is_in_recovery() AND current_setting('transaction_read_only')='off'"
sync_ready="SELECT EXISTS(SELECT FROM pg_stat_replication WHERE state='streaming' AND sync_state='sync')"
leader() {
    local node found=""
    for node in pg1 pg2 pg3; do
        if [[ "$(sql "$node" "$writable" || true)" == t ]]; then
            [[ -z "$found" ]] || return 2
            found="$node"
        fi
    done
    printf '%s' "$found"
}
wait_recovery() {
    local old=$1 next
    for ((attempt=0;attempt<60;attempt++)); do
        next="$(leader)" || { echo "Two writable primaries observed." >&2; return 1; }
        if [[ -n "$next" && "$next" != "$old" && "$(sql "$next" "$sync_ready" || true)" == t ]]; then
            [[ "$(sql "$old" "$writable" || true)" != t ]] || return 1
            printf '%s\n' "$next"
            return 0
        fi
        sleep 1
    done
    echo "No replacement primary with synchronous replication." >&2
    return 1
}
wait_standby() {
    for ((attempt=0;attempt<70;attempt++)); do
        if [[ "$(sql "$1" 'SELECT pg_is_in_recovery()' || true)" == t ]] &&
           [[ "$(sql "$2" "SELECT EXISTS(SELECT FROM pg_stat_replication WHERE application_name='$1' AND state='streaming')" || true)" == t ]]; then return 0; fi
        sleep 1
    done
    echo "$1 did not rejoin as a streaming standby." >&2
    return 1
}
CGO_ENABLED=0 go test -c -o "$scratch/pilot.test" ./cmd/omnitrix
app_image="$(docker inspect -f '{{.Image}}' "$("${compose[@]}" ps -q app)")"
"${smoke[@]}" --save-state "$scratch/baseline.json"
for fault in host-loss partition; do
    old="$(leader)"
    [[ "$old" =~ ^pg[123]$ && "$(sql "$old" "$sync_ready")" == t ]]
    barrier="$scratch/$fault"
    mkdir "$barrier"
    test_container="$(docker run -d --network "${project}_storage" --user "$(id -u):$(id -g)" \
        -v "$scratch/pilot.test:/pilot.test:ro" -v "$barrier:/lab" -v "$config/database-quorum-url:/database-url:ro" \
        -e TMPDIR=/lab -e OMNITRIX_TEST_DATABASE_FILE=/database-url -e OMNITRIX_TEST_PROMOTION_BARRIER=/lab \
        --workdir /opt/omnitrix/cmd/omnitrix --entrypoint /pilot.test "$app_image" -test.v -test.run '^TestPilotIdentityFlow$')"
    for ((attempt=0;attempt<35;attempt++)); do
        [[ -f "$barrier/ready" ]] && break
        if [[ "$(docker inspect -f '{{.State.Running}}' "$test_container")" != true ]]; then docker logs "$test_container"; exit 1; fi
        sleep 1
    done
    [[ -f "$barrier/ready" ]]
    if [[ "$fault" == host-loss ]]; then
        "${compose[@]}" kill "$old" "etcd${old#pg}"
    else
        isolated="$old"
        docker network disconnect "${project}_quorum" "$("${compose[@]}" ps -q "$old")"
    fi
    new="$(wait_recovery "$old")"
    if [[ "$fault" == partition ]]; then
        # Probe the isolated data plane directly, bypassing HAProxy. The old
        # PostgreSQL node must refuse a read-write transaction.
        if sql "$old" 'BEGIN READ WRITE; SELECT 1; ROLLBACK;' >/dev/null; then
            echo "Isolated former primary accepted a read-write transaction." >&2
            exit 1
        fi
    fi
    touch "$barrier/promoted"
    exit_code="$(timeout 100 docker wait "$test_container")"
    docker logs "$test_container"
    [[ "$exit_code" == 0 ]]
    docker rm "$test_container" >/dev/null
    test_container=""
    "${smoke[@]}" --verify-state "$scratch/baseline.json" --save-state "$scratch/baseline.json"
    if [[ "$fault" == host-loss ]]; then
        "${compose[@]}" start "etcd${old#pg}" "$old"
    else
        docker network connect --alias "$old" "${project}_quorum" "$("${compose[@]}" ps -q "$old")"
        isolated=""
    fi
    wait_standby "$old" "$new"
    echo "$fault passed: $new writable, $old rejoined as a streaming standby."
done
