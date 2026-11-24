import csv
import tempfile
import unittest
from pathlib import Path

from rsu.capture_sim import split_trace, main as capture_main
from traffic.generate_trace import main as trace_main


def _trace(tmp: Path, **extra) -> Path:
    out = tmp / "t.csv"
    args = ["--duration", "300", "--seed", "4", "--exit-fraction", "0.1",
            "--entry-fraction", "0.1", "--out", str(out), "--quiet"]
    for k, v in extra.items():
        args += [f"--{k.replace('_', '-')}", str(v)]
    assert trace_main(args) == 0
    return out


def _read(p: Path):
    with p.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


class CaptureSimTest(unittest.TestCase):
    def test_split_matches_passes_and_is_sorted(self):
        with tempfile.TemporaryDirectory() as d:
            trace = _read(_trace(Path(d)))
            cams = split_trace(trace, 50, 200, seed=1)
            self.assertEqual(len(cams["A"]), sum(r["passes_a"] == "1" for r in trace))
            self.assertEqual(len(cams["B"]), sum(r["passes_b"] == "1" for r in trace))
            by_id = {r["vehicle_id"]: r for r in trace}
            for cam, col in (("A", "t_a"), ("B", "t_b")):
                ts = [float(r["t"]) for r in cams[cam]]
                self.assertEqual(ts, sorted(ts))
                for r in cams[cam]:
                    self.assertEqual(r["t"], by_id[r["vehicle_id"]][col])  # verbatim string
                    self.assertTrue(50 * 1024 <= int(r["photo_bytes"]) <= 200 * 1024)

    def test_photo_sizes_reproducible(self):
        with tempfile.TemporaryDirectory() as d:
            trace = _read(_trace(Path(d)))
            self.assertEqual(split_trace(trace, 50, 200, 3), split_trace(trace, 50, 200, 3))
            self.assertNotEqual(split_trace(trace, 50, 200, 3), split_trace(trace, 50, 200, 4))

    def test_cli_writes_both_cameras(self):
        with tempfile.TemporaryDirectory() as d:
            trace = _trace(Path(d))
            out = Path(d) / "run"
            self.assertEqual(capture_main(["--trace", str(trace), "--out-dir", str(out)]), 0)
            for cam in "AB":
                rows = _read(out / f"camera_{cam}.csv")
                self.assertTrue(rows)
                self.assertEqual(list(rows[0]), ["vehicle_id", "plate", "vehicle_class",
                                                 "t", "photo_bytes"])

    def test_bad_photo_range(self):
        with self.assertRaises(ValueError):
            split_trace([], 0, 10, 0)


if __name__ == "__main__":
    unittest.main()
