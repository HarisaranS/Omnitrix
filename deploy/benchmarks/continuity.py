"""Audit elapsed coverage independently from final database correctness."""
import csv
from datetime import datetime
from pathlib import Path
import re
import sys


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def gaps(times):
    return sum(not 0 < b-a <= 90 for a, b in zip(times, times[1:]))


def verify(folder):
    log = (folder / "run.log").read_text()
    start = timestamp(re.search(r"running soak workload .* at (\S+)", log)[1])
    points = [(timestamp(t), int(n)) for t, n in re.findall(r"progress utc=(\S+) accepted=(\d+)", log)]
    with (folder / "resources.csv").open() as stream:
        samples = [timestamp(row["utc"]) for row in csv.DictReader(stream)
                   if row["requested_checkpoints"] and timestamp(row["utc"]) <= start+86400]
    for times in ([t for t, _ in points], samples):
        if (not times or abs(times[0]-start)>90 or abs(times[-1]-start-86400)>90
                or gaps(times)):
            return False
    return points[-1][1] == 4320000 and "accepted 4320000 events in 24h" in log


if __name__ == "__main__":
    if not verify(Path(sys.argv[1])):
        sys.exit("Incomplete continuous coverage")
    print("Continuous intake and resource coverage verified")
