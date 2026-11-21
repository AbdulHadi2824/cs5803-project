import csv
import json
import tempfile
import unittest
from pathlib import Path

from traffic.generate_trace import TraceConfig, generate, main, summarize


class GenerateTraceTest(unittest.TestCase):
    def test_reproducible_with_seed(self):
        cfg = TraceConfig(duration_s=300, seed=7)
        a, b = generate(cfg), generate(TraceConfig(duration_s=300, seed=7))
        self.assertEqual(a, b)
        self.assertNotEqual(a, generate(TraceConfig(duration_s=300, seed=8)))

    def test_flow_close_to_requested(self):
        cfg = TraceConfig(lanes=3, flow_veh_h_lane=1800, duration_s=3600, seed=1)
        n = len(generate(cfg))
        expected = 3 * 1800
        # Poisson count: sd = sqrt(5400) ~ 73; allow 4 sd.
        self.assertLess(abs(n - expected), 4 * expected ** 0.5)

    def test_min_headway_per_lane(self):
        cfg = TraceConfig(lanes=2, flow_veh_h_lane=2000, duration_s=1800,
                          min_headway_s=1.2, seed=3)
        by_lane = {}
        for v in generate(cfg):
            by_lane.setdefault(v.lane_a, []).append(v.t_a)
        for ts in by_lane.values():
            ts.sort()
            gaps = [b - a for a, b in zip(ts, ts[1:])]
            # quantization can shave at most one resolution step
            self.assertGreaterEqual(min(gaps), 1.2 - cfg.time_resolution_s - 1e-9)

    def test_labels_match_rounded_travel_times(self):
        cfg = TraceConfig(lanes=2, duration_s=3600, violator_fraction=0.2,
                          truck_fraction=0.3, seed=11)
        vs = generate(cfg)
        for v in vs:
            threshold = cfg.section_km / v.limit_kmh * 3600
            self.assertEqual(v.is_violator, v.travel_time_s < threshold, v)
        frac = summarize(vs, cfg)["violator_fraction_observed"]
        self.assertAlmostEqual(frac, 0.2, delta=0.03)

    def test_plates_unique_and_formatted(self):
        vs = generate(TraceConfig(duration_s=3600, seed=5))
        plates = [v.plate for v in vs]
        self.assertEqual(len(plates), len(set(plates)))
        for p in plates:
            parts = p.split("-")
            self.assertIn(len(parts), (2, 3), p)

    def test_partial_vehicles(self):
        cfg = TraceConfig(duration_s=3600, exit_fraction=0.1, entry_fraction=0.1,
                          violator_fraction=0.5, seed=2)
        for v in generate(cfg):
            if not (v.passes_a and v.passes_b):
                self.assertFalse(v.is_violator)
                self.assertIsNone(v.travel_time_s)
                self.assertTrue(v.t_a is None or v.t_b is None)

    def test_invalid_config_rejected(self):
        with self.assertRaises(ValueError):
            generate(TraceConfig(violator_fraction=1.5))
        with self.assertRaises(ValueError):
            generate(TraceConfig(flow_veh_h_lane=3600, min_headway_s=1.0))

    def test_cli_writes_csv_and_meta(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "t.csv"
            rc = main(["--duration", "120", "--seed", "1", "--quiet",
                       "--out", str(out)])
            self.assertEqual(rc, 0)
            with out.open(encoding="utf-8", newline="") as f:
                rows = list(csv.DictReader(f))
            meta = json.loads(out.with_suffix(".meta.json").read_text(encoding="utf-8"))
            self.assertEqual(len(rows), meta["summary"]["vehicles"])
            self.assertEqual(meta["config"]["seed"], 1)
            self.assertEqual(main(["--violator-fraction", "2", "--quiet",
                                   "--out", str(out)]), 2)


if __name__ == "__main__":
    unittest.main()
