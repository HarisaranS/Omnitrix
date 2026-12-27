#!/usr/bin/env bash
# Run in a new private directory. This never connects to the demo database.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
case "${1:-}" in
  soak24|soak-smoke|multi24|multi|multi-smoke) profile="$1";;
  *) echo "usage: soak.sh soak24|soak-smoke|multi24|multi|multi-smoke" >&2; exit 2;;
esac
export PATH="/usr/lib/postgresql/16/bin:$PATH"
export PGHOST="$PWD/.omnitrix-local/soak/$profile" PGUSER=postgres PGPORT=55561 PGDATABASE=soak
unset PGSERVICE PGHOSTADDR PGPASSWORD PGPASSFILE PGOPTIONS
mkdir -p -m 700 .omnitrix-local/soak
if [[ $profile == multi* && $profile != multi24 ]]; then
  PGHOST=$(mktemp -d "$PGHOST.XXXXXXXX")
  echo "$PGHOST"
  export OMNITRIX_SAMPLE_SECONDS=5
else
  mkdir -m 700 "$PGHOST"
fi
exec >>"$PGHOST/service.log" 2>&1
printf 'STARTING\n' >"$PGHOST/status"
verified=0
cleanup() {
  result=$?
  trap - EXIT INT TERM HUP
  if [[ $result -eq 0 && $verified != 1 ]]; then result=1; fi
  if [[ -n "${monitor:-}" ]]; then kill "$monitor" 2>/dev/null || true; wait "$monitor" || true; fi
  if [[ -e "$PGHOST/data/postmaster.pid" ]]; then pg_ctl -D "$PGHOST/data" -m fast -w stop || result=1; fi
  if [[ $result -eq 0 ]]; then echo PASS; else echo "FAIL $result"; fi >"$PGHOST/status"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
trap 'exit 129' HUP
if [[ $profile == multi24 ]]; then
  systemd-inhibit --what=sleep:idle --mode=block --why="Omnitrix 24-hour test" \
    bash deploy/benchmarks/awake.sh "$$" "$PGHOST" &
  for attempt in {1..50}; do
    [[ -f "$PGHOST/awake" ]] && break
    sleep .1
  done
  [[ -f "$PGHOST/awake" ]] || { echo "Sleep protection unavailable"; exit 1; }
fi
go test -c -o "$PGHOST/load.test" ./cmd/omnitrix
initdb -D "$PGHOST/data" -U postgres --auth-local=trust --auth-host=reject --no-locale -E UTF8
write_options=""
if [[ $profile == multi* ]]; then
  write_options="-c shared_buffers=1GB -c autovacuum_naptime=10s -c bgwriter_delay=50ms -c bgwriter_lru_maxpages=500 -c backend_flush_after=256kB -c wal_buffers=16MB"
fi
pg_ctl -D "$PGHOST/data" -l "$PGHOST/postgres.log" -w start -o "-h '' -k $PGHOST -p $PGPORT -c max_wal_size=4GB -c shared_buffers=512MB -c wal_compression=pglz -c log_min_duration_statement=500 -c log_parameter_max_length=0 $write_options"
psql -X -v ON_ERROR_STOP=1 -d postgres -c "CREATE ROLE omnitrix_app LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS" -c "CREATE ROLE omnitrix_archive LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS"
createdb soak
for file in db/[0-9][0-9][0-9]_*.sql; do psql -Xq -v ON_ERROR_STOP=1 -f "$file"; done
export OMNITRIX_RUN_LOAD="$profile" OMNITRIX_TEST_DATABASE="postgresql://omnitrix_app@/soak?host=$PGHOST&port=$PGPORT&sslmode=disable"
cd cmd/omnitrix
"$PGHOST/load.test" -test.timeout=26h -test.v -test.run='^TestPilotLoad$' >"$PGHOST/run.log" 2>&1 &
runner=$!
echo RUNNING >"$PGHOST/status"
python3 ../../deploy/benchmarks/monitor.py "$runner" &
monitor=$!
# A failed monitor must also stop intake, including on low disk.
set +e
wait -n -p finished "$runner" "$monitor"
code=$?
set -e
if [[ "$finished" != "$runner" ]]; then
  kill "$runner" 2>/dev/null || true
  wait "$runner" || true
  echo "Monitor terminated early"
  exit 1
fi
kill "$monitor" 2>/dev/null || true
wait "$monitor" || true
monitor=
echo VERIFYING >"$PGHOST/status"
expected=4320000
if [[ "$profile" == multi ]]; then expected=210000; fi
if [[ "$profile" == multi-smoke ]]; then expected=25500; fi
if [[ "$profile" == soak-smoke ]]; then expected=1200; fi
psql -X -v expected="$expected" -v ON_ERROR_STOP=1 -f ../../deploy/benchmarks/reconcile.sql >"$PGHOST/reconciliation.log"
grep -qx RECONCILED "$PGHOST/reconciliation.log"
grep -q "^--- PASS: TestPilotLoad " "$PGHOST/run.log"
if [[ $profile == multi24 ]]; then
  python3 ../../deploy/benchmarks/continuity.py "$PGHOST"
fi
verified=1
exit "$code"
