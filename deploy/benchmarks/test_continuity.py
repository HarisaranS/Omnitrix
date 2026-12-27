from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from continuity import verify


class Coverage(unittest.TestCase):
    def test_coverage(self):
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            def stamp(i):
                return datetime.fromtimestamp(i * 60, timezone.utc).isoformat()
            lines = [f"running soak workload for 24h at {stamp(0)}"]
            lines += [f"progress utc={stamp(i)} accepted={i*3000}" for i in range(1441)]
            lines.append("accepted 4320000 events in 24h0m0.1s")
            log = folder / "run.log"
            log.write_text("\n".join(lines))
            samples = folder / "resources.csv"
            rows = ["utc,requested_checkpoints"]+[f"{stamp(i)},0" for i in range(1441)]
            samples.write_text("\n".join(rows))
            self.assertTrue(verify(folder))
            samples.write_text("\n".join(rows[:100]+rows[101:]))
            self.assertFalse(verify(folder))
            samples.write_text("\n".join(rows))
            log.write_text("\n".join(lines[:500]+lines[501:]))
            self.assertFalse(verify(folder))
