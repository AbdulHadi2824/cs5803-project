"""Server join / release and police parsing (no crypto needed; runs anywhere).

The full encrypted pipeline is checked by experiments/run_e2e.py in WSL.
"""

import json
import random
import tempfile
import unittest
from pathlib import Path

from police.open_evidence import normalize_plate, parse_evidence
from server import join as J
from server.batchfile import read_batch, read_dir
from server.release import release


def write_batch(d: Path, camera: str, slot: int, recs, batch_cs=6000, q_cs=10, p=65537):
    """recs: list of (tag, tag_prev or None, evidence string)."""
    d.mkdir(parents=True, exist_ok=True)
    lines = ["roadside-he-batch v1", "section S1", f"camera {camera}", f"slot {slot}",
             f"batch_cs {batch_cs}", f"upload_cs {(slot + 1) * batch_cs}", f"q_cs {q_cs}",
             f"p {p}", f"nonce {slot}", f"n {len(recs)}",
             "ct" + "".join(f" {i}" for i in range(len(recs)))]
    lines += [f"rec {t} {tp or '-'} {ev}" for t, tp, ev in recs]
    (d / f"batch_{slot:06d}.txt").write_text("\n".join(lines) + "\n", encoding="ascii")


class TestTiming(unittest.TestCase):
    def test_round_half_up_matches_rsu(self):
        self.assertEqual(J.round_half_up_div(145, 10), 15)  # 1.45 s -> 15 (E7)
        self.assertEqual(J.round_half_up_div(144, 10), 14)
        self.assertEqual(J.round_half_up_div(0, 10), 0)

    def test_threshold_favours_driver(self):
        self.assertEqual(J.threshold_units("5", "120", "0", 10), 1499)   # dT = 150 s
        self.assertEqual(J.threshold_units("5", "120", "3", 10), 1463)   # dT = 146.34 s
        self.assertEqual(J.threshold_units("5", "100", "0", 10), 1799)

    def test_r_max_matches_design_table(self):
        # docs/timestamp_encoding.md, "Option A masking is weak at p = 65537"
        for batch_s, r in ((10, 163), (60, 27), (128, 12), (300, 5)):
            self.assertEqual(J.r_max_for(65537, batch_s * 100, 10), r)

    def test_classify_examples(self):
        self.assertEqual(J.classify(0, 1, 1499, 6000, 10), "violation")  # < 120 s
        self.assertEqual(J.classify(0, 2, 1499, 6000, 10), "he")
        self.assertEqual(J.classify(0, 3, 1499, 6000, 10), "he")
        self.assertEqual(J.classify(0, 4, 1499, 6000, 10), "compliant")  # > 180 s

    def test_bounds_and_mask_are_sound(self):
        """True delta always lies in the slot bounds, certain decisions agree
        with delta < theta, and Option A never wraps mod p."""
        rng = random.Random(3)
        batch_cs, q_cs, p, theta = 6000, 10, 65537, 1499
        r_max = J.r_max_for(p, batch_cs, q_cs)
        for _ in range(20000):
            ta = rng.randrange(0, 360000)
            tb = ta + rng.randrange(0, 40000)
            sa, sb = ta // batch_cs, tb // batch_cs
            delta = J.round_half_up_div(tb, q_cs) - J.round_half_up_div(ta, q_cs)
            lo, hi = J.delta_bounds(sa, sb, batch_cs, q_cs)
            self.assertTrue(lo <= delta <= hi)
            d = J.classify(sa, sb, theta, batch_cs, q_cs)
            if d != "he":
                self.assertEqual(d == "violation", delta < theta)
            else:
                x = theta - 1 - delta
                for r in (1, r_max):
                    for e in (0, r - 1):
                        m = r * x + e
                        self.assertLessEqual(abs(m), (p - 1) // 2)
                        self.assertEqual(m >= 0, delta < theta)


class TestJoin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_join_rules(self):
        A, B = self.d / "A", self.d / "B"
        write_batch(A, "A", 0, [("t1", None, "a1"), ("t2", None, "a2"), ("t3", None, "a3")])
        write_batch(A, "A", 1, [("t1", None, "a1b"), ("t5", None, "a5")])
        write_batch(A, "A", 2, [])
        write_batch(B, "B", 2, [("t1", None, "b1"), ("t2", None, "b2"), ("zz", "t3", "b3")])
        write_batch(B, "B", 3, [("t9", None, "b9")])
        write_batch(B, "B", 40, [("t5", None, "b5")])  # 39 slots after A: beyond W = 30 min
        pairs, c = J.join(read_dir(A), read_dir(B), 1499, 180000)
        got = {(q.a.slot, q.a.idx, q.b.slot, q.b.idx) for q in pairs}
        # t1 seen twice at A: the latest A record (slot 1) is used; t3 joins via tag_prev.
        self.assertEqual(got, {(1, 0, 2, 0), (0, 1, 2, 1), (0, 2, 2, 2)})
        self.assertEqual(c["unmatched_b"], 1)
        self.assertEqual(c["dropped_window"], 1)
        self.assertEqual(c["unmatched_a"], 5 - 3)
        self.assertEqual({q.decision for q in pairs}, {"violation", "he"})

    def test_cli_outputs_and_release(self):
        A, B, out = self.d / "A", self.d / "B", self.d / "join"
        write_batch(A, "A", 0, [("t1", None, "EA1"), ("t2", None, "EA2"), ("t3", None, "EA3")])
        write_batch(B, "B", 1, [("t1", None, "EB1")])               # certain violation
        write_batch(B, "B", 2, [("t2", None, "EB2"), ("t3", None, "EB3")])  # HE
        self.assertEqual(J.main(["--a-batches", str(A), "--b-batches", str(B),
                                 "--out", str(out)]), 0)
        s = json.loads((out / "join_summary.json").read_text())
        self.assertEqual((s["theta_units"], s["r_max"]), (1499, 27))
        self.assertEqual((s["counts"]["certain_violation"], s["counts"]["he"]), (1, 2))
        jobs = (out / "jobs.txt").read_text().splitlines()
        self.assertEqual(jobs[:3], ["roadside-he-jobs v1", "p 65537", "r_max 27"])
        pair_lines = [l.split() for l in jobs if l.startswith("pair ")]
        self.assertEqual([(l[2], l[3], l[4], l[5], l[6]) for l in pair_lines],
                         [("A0", "1", "B2", "0", "1499"), ("A0", "2", "B2", "1", "1499")])
        batch_lines = {l.split()[1]: l.split()[2] for l in jobs if l.startswith("batch ")}
        self.assertEqual(read_batch(out / batch_lines["B2"]).slot, 2)

        # DA says: first HE pair violates, second does not.
        he = self.d / "he"
        he.mkdir()
        ids = [int(l[1]) for l in pair_lines]
        (he / "he_map.tsv").write_text(
            "result\tslot\tpair_id\n" + f"0\t1\t{ids[0]}\n0\t2\t{ids[1]}\n")
        dec = self.d / "decisions.txt"
        dec.write_text("0 1 1\n0 2 0\n")
        police = self.d / "police"
        r = release(out, he, dec, police)
        self.assertEqual((r["forwarded"], r["forwarded_certain"], r["forwarded_he"]), (2, 1, 1))
        files = sorted(p.read_text() for p in police.glob("evidence_*.txt"))
        self.assertEqual(files, ["A EA1\nB EB1\n", "A EA2\nB EB2\n"])

        dec.write_text("0 1 1\n")  # a missing decision must not be silently dropped
        with self.assertRaises(ValueError):
            release(out, he, dec, police)


class TestPolice(unittest.TestCase):
    def test_parse_evidence(self):
        blob = (b"roadside-he evidence v1\nplate=LEA-1234\nt=12.34\ncamera=A\nclass=car\n"
                b"photo_bytes=3\n\n\x00\n\n")
        ev = parse_evidence(blob)
        self.assertEqual((ev.plate, ev.t, ev.camera, ev.vehicle_class, ev.photo_bytes),
                         ("LEA-1234", "12.34", "A", "car", 3))
        with self.assertRaises(ValueError):
            parse_evidence(blob[:-1])

    def test_normalize_plate(self):
        self.assertEqual(normalize_plate("lea 1234"), normalize_plate("LEA-1234"))


if __name__ == "__main__":
    unittest.main()
