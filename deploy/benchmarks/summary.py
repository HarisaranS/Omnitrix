"""Summarize a single isolated run without connecting to either database."""
import argparse
import csv
import re
import time
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("profile", nargs="?", default="soak24", help="soak profile or printed multi run directory name")
profile = parser.parse_args().profile
if not re.fullmatch(r"interrupted-[0-9]{8}|soak24|multi24|soak-smoke|multi(?:-smoke)?\.[a-zA-Z0-9]{8}", profile):
    parser.error("Expected a soak profile or multi run directory name")
folder = Path(__file__).resolve().parents[2] / ".omnitrix-local/soak" / profile
status = (folder / "status").read_text().strip()
if status == "PASS" and (
    not (folder / "reconciliation.log").exists()
    or "RECONCILED" not in (folder / "reconciliation.log").read_text().splitlines()
    or "--- PASS: TestPilotLoad " not in (folder / "run.log").read_text()
):
    status = "INCOMPLETE"
log = folder / "run.log"
samples = folder / "resources.csv"
if status == "RUNNING":
    # The service can lose power before its EXIT trap updates the status.
    now = time.time()
    stale = [path.name for path in (log, samples)
             if now - (path if path.exists() else folder / "status").stat().st_mtime > 180]
    if stale:
        status = "STALE (check service, no recent updates in " + ", ".join(stale) + ")"
print("Status", status)
lines = log.read_text().splitlines() if log.exists() else []
if profile in ("multi24", "soak24"):
    accepted = next((int(m[1]) for line in reversed(lines)
                     if (m := re.search(r"progress utc=\S+ accepted=(\d+)", line))), 0)
    print(f"Last reported intake {accepted:,}/4,320,000 ({accepted / 43200:.2f}%)")
for line in lines:
    if "running soak workload" in line:
        print(line.strip())
last = max((n for n, line in enumerate(lines) if "progress utc=" in line), default=0)
for line in lines[last:]:
    print(line.strip())
rows = []
if samples.exists():
    with samples.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
if rows:
    print("Samples", len(rows), "latest", rows[-1]["utc"])
    for metric in rows[0]:
        if metric == "utc":
            continue
        values = [float(row[metric]) for row in rows if row.get(metric)]
        if values:
            print(f"{metric:24} min={min(values):.2f} max={max(values):.2f} latest={values[-1]:.2f}")
if (folder / "reconciliation.log").exists():
    print((folder / "reconciliation.log").read_text().strip())
