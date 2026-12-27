"""Sample an isolated PostgreSQL cluster and the local host at the configured interval."""
import csv
import datetime
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

root = Path(os.environ["PGHOST"])
runner = int(sys.argv[1])
reserve = 8 * 1024**3
query = """
SELECT pg_database_size(current_database()),
 (SELECT count(*) FROM (SELECT 1 FROM omnitrix.events
   WHERE tenant=(SELECT tenant FROM omnitrix.events LIMIT 1) AND processed_at IS NULL LIMIT 20001) q),
 (SELECT count(*) FROM (SELECT 1 FROM omnitrix.events
   WHERE tenant=(SELECT tenant FROM omnitrix.events LIMIT 1) AND processed_at IS NOT NULL AND NOT behavior_checked
   AND (normalized ? 'endpoint' OR normalized->>'class_uid' IN ('3002','6003')) AND source <> 'onboarding-test'
   LIMIT 20001) q),
 (SELECT wal_bytes FROM pg_stat_wal),
 (SELECT checkpoints_req FROM pg_stat_bgwriter);
"""


def cpu():
    values = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    return sum(values), values[3] + values[4]


def memory(path):
    return {line.split()[0].strip(":"): int(line.split()[1]) for line in Path(path).read_text().splitlines()
            if line.startswith(("MemAvailable:", "SwapFree:", "VmRSS:"))}


previous, idle = cpu()
time.sleep(1)
with (root / "resources.csv").open("x", newline="", buffering=1) as output:
    writer = csv.writer(output)
    writer.writerow(["utc", "host_cpu_pct", "available_kib", "swap_free_kib", "runner_rss_kib", "free_bytes",
                     "database_bytes", "pending_detection", "pending_behavior", "wal_bytes", "requested_checkpoints"])
    failures = 0
    interval = int(os.getenv("OMNITRIX_SAMPLE_SECONDS", "60"))
    deadline = time.monotonic()
    while True:
        free = shutil.disk_usage(root).free
        if free < reserve:
            raise SystemExit("Disk reserve reached, stopping test")
        mem = memory("/proc/meminfo")
        rss = memory(f"/proc/{runner}/status")["VmRSS"]
        total, wait = cpu()
        usage = round(100 * (1 - (wait - idle) / max(1, total - previous)), 2)
        previous, idle = total, wait
        try:
            result = subprocess.run(["psql", "-XAt", "-F", ",", "-c", query], timeout=15,
                                    capture_output=True, text=True, check=True)
            stats = result.stdout.strip().split(",")
            failures = 0
        except (subprocess.SubprocessError, OSError):
            stats = [""] * 5
            failures += 1
            if failures >= 3:
                raise SystemExit("Database monitoring unavailable for three samples")
        writer.writerow([datetime.datetime.now(datetime.timezone.utc).isoformat(), usage, mem["MemAvailable"],
                         mem["SwapFree"], rss, free, *stats])
        deadline += interval
        time.sleep(max(0, deadline-time.monotonic()))
