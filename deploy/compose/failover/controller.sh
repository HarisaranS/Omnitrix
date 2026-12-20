#!/usr/bin/env bash
# Single-host lab controller. Docker's local control plane supplies the fence.
set -euo pipefail
umask 077
config="$(cd "${1:?configuration directory required}" && pwd)"
project="${2:?disposable project required}"
compose=(docker compose -f compose.yaml -f compose.failover.yaml --env-file "$config/compose.env" -p "$project" --profile ha)
exec 9>"$config/failover.lock"
flock -n 9 || { echo "A controller already owns this lab." >&2; exit 1; }
state="$config/current-primary"
[[ ! -e "$config/failover-in-progress" ]] || {
    echo "An interrupted transition requires inspection. Leaving database roles unchanged." >&2
    exit 1
}
primary=db
if [[ -f "$state" ]]; then read -r primary < "$state"; fi

sql() {
    local node=$1
    shift
    timeout 10 "${compose[@]}" exec -T -u postgres "$node" psql -XAt -d omnitrix -v ON_ERROR_STOP=1 "$@"
}
wait_true() {
    local node=$1 query=$2 result
    for ((attempt=0;attempt<60;attempt++)); do
        if result="$(sql "$node" -c "$query" 2>/dev/null)" && [[ "$result" == t ]]; then return 0; fi
        sleep 1
    done
    return 1
}
streaming="SELECT EXISTS (SELECT FROM pg_stat_replication WHERE application_name='omnitrix_standby' AND state='streaming')"
synchronous="SELECT EXISTS (SELECT FROM pg_stat_replication WHERE application_name='omnitrix_standby' AND state='streaming' AND sync_state='sync')"
set_sync() {
    sql "$1" -c "ALTER SYSTEM SET synchronous_standby_names='$2'" -c 'SELECT pg_reload_conf()' >/dev/null
}

while true; do
    case "$primary" in db) standby=db-standby ;; db-standby) standby=db ;; *) exit 1 ;; esac
    [[ "$(sql "$primary" -c 'SELECT NOT pg_is_in_recovery()')" == t ]]
    [[ "$(sql "$standby" -c 'SELECT pg_is_in_recovery()')" == t ]]
    wait_true "$primary" "$synchronous"
    old_id="$("${compose[@]}" ps --all -q "$primary")"
    new_id="$("${compose[@]}" ps --all -q "$standby")"
    [[ -n "$old_id" && -n "$new_id" && "$old_id" != "$new_id" ]]
    echo "Watching $primary with synchronous standby $standby."
    printf '%s\n' "$primary" > "$config/failover-armed"
    while [[ "$(docker inspect -f '{{.State.Running}}' "$old_id")" == true ]]; do sleep 1; done
    # No promotion on network errors or SQL timeouts. Only a locally verified stop qualifies.
    [[ "$(docker inspect -f '{{.State.Status}}' "$old_id")" == exited ]]
    printf '%s %s\n' "$primary" "$standby" > "$config/failover-in-progress"
    docker update --restart=no "$old_id" >/dev/null
    docker stop "$old_id" >/dev/null
    [[ "$(docker inspect -f '{{.State.Status}}' "$old_id")" == exited ]]
    "${compose[@]}" run --rm --no-deps --entrypoint /bin/sh "$primary" -eu -c \
        'touch /var/lib/postgresql/data/.omnitrix-fenced'
    # Docker's stopped state and the volume fence must agree. Prove the real
    # service entrypoint refuses a restart before allowing the other node to write.
    docker start "$old_id" >/dev/null
    fence_exit="$(timeout 8 docker wait "$old_id")"
    [[ "$fence_exit" == 1 && "$(docker inspect -f '{{.State.Status}}' "$old_id")" == exited ]]
    echo "Verified fenced $primary rejects restart."
    [[ "$(sql "$standby" -c 'SELECT pg_is_in_recovery()')" == t ]]
    data_directory="$(sql "$standby" -c 'SHOW data_directory')"
    "${compose[@]}" exec -T -u postgres "$standby" pg_ctl -D "$data_directory" promote -w -t 30
    wait_true "$standby" 'SELECT NOT pg_is_in_recovery()'
    set_sync "$standby" ""
    echo "Fenced $primary and promoted $standby."

    # Keep the fence while the full base backup is in progress. Only disarm it
    # after installing a completed physical standby directory.
    "${compose[@]}" run --rm --no-deps --entrypoint /bin/sh "$primary" -eu -c '
        d=/var/lib/postgresql/data
        test -f "$d/.omnitrix-fenced"
        /bin/sh /opt/failover/clone.sh "$1"
        test -f "$d/$(cat "$d/.omnitrix-cluster")/standby.signal"
        rm "$d/.omnitrix-fenced"
    ' rebuild "$standby"
    docker start "$old_id" >/dev/null
    wait_true "$primary" 'SELECT pg_is_in_recovery()'
    wait_true "$standby" "$streaming"
    set_sync "$standby" 'FIRST 1 (omnitrix_standby)'
    wait_true "$standby" "$synchronous"
    flush_lsn="$(sql "$standby" -c 'SELECT pg_current_wal_flush_lsn()')"
    [[ "$flush_lsn" =~ ^[0-9A-F]+/[0-9A-F]+$ ]]
    wait_true "$standby" "SELECT EXISTS (SELECT FROM pg_stat_replication WHERE application_name='omnitrix_standby'
        AND sync_state='sync' AND state='streaming' AND flush_lsn >= '$flush_lsn'::pg_lsn)"
    docker update --restart=unless-stopped "$old_id" >/dev/null
    printf '%s\n' "$standby" > "$state.new"
    mv "$state.new" "$state"
    rm "$config/failover-in-progress"
    echo "$primary rejoined as a synchronous standby of $standby."
    primary=$standby
done
