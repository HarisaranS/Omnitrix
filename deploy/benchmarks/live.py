"""Publish aggregate metrics only, from the private multi24 fixture cluster."""
import csv
import datetime as dt
import json
from continuity import gaps as count_gaps
from pathlib import Path
import re
import subprocess
import time

here = Path(__file__).resolve().parent
local = here.parents[1] / ".omnitrix-local"
root = local / "soak/multi24"
out = local / "pipeline"
out.mkdir(mode=0o700, exist_ok=True)


def stamp(value):
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def power():
    for battery in Path("/sys/class/power_supply").glob("*"):
        try:
            if (battery / "status").read_text().strip() == "Discharging":
                return int((battery / "capacity").read_text())
        except (OSError, ValueError):
            continue
    return None


def workflow(log):
    return {name: value for name, value in re.findall(
        r"(alerts|case detail|event search|case workflow): count=\d+ recent_p95=(\S+)",
        log.rsplit("progress utc=", 1)[-1])}


def publish():
    status = (root / "status").read_text().strip()
    log = (root / "run.log").read_text()
    with (root / "resources.csv").open() as stream:
        samples = [r for r in csv.DictReader(stream) if r.get("requested_checkpoints")]
    points = re.findall(r"progress utc=(\S+) accepted=(\d+) replayed=(\d+)", log)
    if not samples or not points:
        return
    latest, accepted, retries = points[-1]
    rates = []
    gaps = 0
    for (t, n, _), (u, m, _) in zip(points, points[1:]):
        seconds = stamp(u) - stamp(t)
        if seconds > 90 or seconds <= 0:
            gaps += 1
            rates.append(None)
        else:
            rates.append(round((int(m)-int(n))/seconds, 1))
    end = max(0, int(accepted)-500)
    sources = []
    if status == "RUNNING" and end:
        result = subprocess.run(["/usr/lib/postgresql/16/bin/psql", "-XAtq", "-v", "ON_ERROR_STOP=1",
                                 "-v", f"end={end}", "-f", str(here / "live.sql")],
                                env={"PGHOST": str(root), "PGPORT": "55561", "PGDATABASE": "soak",
                                     "PGUSER": "postgres"}, capture_output=True, timeout=25, check=True)
        sources = json.loads(result.stdout)
    r = samples[-1]
    heartbeat = root / "awake"
    protected = status == "RUNNING" and heartbeat.exists() and time.time()-heartbeat.stat().st_mtime < 35
    resource_gaps = count_gaps([stamp(row["utc"]) for row in samples])
    started = stamp(points[0][0])
    data = dict(battery=power(), workflow=workflow(log), intakeTime=stamp(latest), resourceTime=stamp(r["utc"]),
                started=started, protected=protected, resourceGaps=resource_gaps, status=status, accepted=int(accepted), retries=int(retries), rates=rates[-30:],
                gaps=gaps, end=end, sources=sources, updated=min(stamp(latest), stamp(r["utc"])),
                cpu=float(r["host_cpu_pct"]), memory=int(r["available_kib"]), disk=int(r["free_bytes"]),
                rss=int(r["runner_rss_kib"]), pending=int(r["pending_detection"]),
                behavior=int(r["pending_behavior"]), errors="first_error=<nil>" not in log.split("progress utc=")[-1],
                reconciled=status == "PASS" and "RECONCILED" in (root / "reconciliation.log").read_text().splitlines())
    temp = out / "snapshot.tmp"
    temp.write_text(json.dumps(data, allow_nan=False))
    temp.replace(out / "snapshot.json")


if __name__ == "__main__":
    previous = None
    while True:
        try:
            # Publish after each resource tick, without repeating the SQL check
            # every time the browser polls or an analyst opens another tab.
            revision = tuple((root / name).stat().st_mtime_ns
                             for name in ("resources.csv", "status"))
            if revision != previous:
                publish()
                previous = revision
        except (OSError, ValueError, IndexError, subprocess.SubprocessError) as error:
            print("Snapshot unavailable", type(error).__name__, flush=True)
        time.sleep(5)
