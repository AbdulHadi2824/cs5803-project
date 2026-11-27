"""Server S, clear part: join camera-A and camera-B batches by linking tag and
decide what batch timing already settles (D11c, D11e).

For every B record S looks for the latest unused A record with the same tag
(or the B record's ``tag_prev``, E4) uploaded no later than the B record and
at most W seconds before it. S only sees which grid slot each record was
uploaded in, so for a pair in slots (sA, sB) it knows the quantised travel
time ``delta = tau_B - tau_A`` lies in [delta_min, delta_max]. Then:

* ``delta_max < theta``  -> certain violation, decided without HE;
* ``delta_min >= theta`` -> certain compliant, deleted without HE;
* otherwise              -> uncertain: sent to the HE path (Option A).

``theta`` is the threshold in units of q (0.1 s): violation iff delta < theta,
with ``theta = ceil(dT / q) - 1`` so quantisation never counts against the
driver (S6 in docs/design_decisions.md).

Outputs in --out:

    jobs.txt           uncertain pairs, for server_violation (C++)
    pairs.tsv          S-private: every pair and its decision
    join_summary.json  counts and parameters

    python -m server.join --a-batches up_A --b-batches up_B \\
        --section-km 5 --limit-kmh 120 --out join
"""

from __future__ import annotations

import argparse
import bisect
import csv
import json
import os
import sys
from dataclasses import dataclass
from fractions import Fraction
from math import ceil
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from server.batchfile import Batch, read_dir

JOBS_MAGIC = "roadside-he-jobs v1"
PASTA_BLOCK = 128


# ---- timing arithmetic (must match rsu/cpp/roadside.cpp) ------------------

def round_half_up_div(a: int, b: int) -> int:
    """round(a / b) with halves rounded up, as tau_from_cs does (E7)."""
    return (2 * a + b) // (2 * b)


def tau_bounds(slot: int, batch_cs: int, q_cs: int) -> Tuple[int, int]:
    """Smallest and largest unreduced tau for a record uploaded in `slot`."""
    lo = round_half_up_div(slot * batch_cs, q_cs)
    hi = round_half_up_div((slot + 1) * batch_cs - 1, q_cs)
    return lo, hi


def delta_bounds(slot_a: int, slot_b: int, batch_cs: int, q_cs: int) -> Tuple[int, int]:
    a_lo, a_hi = tau_bounds(slot_a, batch_cs, q_cs)
    b_lo, b_hi = tau_bounds(slot_b, batch_cs, q_cs)
    return b_lo - a_hi, b_hi - a_lo


def threshold_units(section_km: str, limit_kmh: str, tolerance_kmh: str, q_cs: int) -> int:
    """theta such that `delta < theta` implies the true average speed exceeded
    limit + tolerance, whatever the 0.5-unit rounding of each timestamp."""
    v = Fraction(limit_kmh) + Fraction(tolerance_kmh)
    if v <= 0 or Fraction(section_km) <= 0:
        raise ValueError("section length and limit must be positive")
    dt_units = Fraction(section_km) * 3600 * 100 / (v * q_cs)  # dT / q
    return ceil(dt_units) - 1


def max_span(batch_cs: int, q_cs: int) -> int:
    """Largest tau_hi - tau_lo of one slot (periodic in the slot, period q_cs)."""
    return max(h - l for l, h in (tau_bounds(s, batch_cs, q_cs) for s in range(q_cs)))


def r_max_for(p: int, batch_cs: int, q_cs: int) -> int:
    """Largest Option A mask r with |r*x + e| <= (p-1)/2 for every uncertain
    pair: there |theta - 1 - delta| < 2 * span (docs/timestamp_encoding.md)."""
    return ((p - 1) // 2) // (2 * max_span(batch_cs, q_cs))


def classify(slot_a: int, slot_b: int, theta: int, batch_cs: int, q_cs: int) -> str:
    d_min, d_max = delta_bounds(slot_a, slot_b, batch_cs, q_cs)
    if d_max < theta:
        return "violation"
    if d_min >= theta:
        return "compliant"
    return "he"


# ---- the join ---------------------------------------------------------------

@dataclass
class RecRef:
    batch: Batch
    idx: int

    @property
    def slot(self) -> int:
        return self.batch.slot


@dataclass
class Pair:
    pid: int
    a: RecRef
    b: RecRef
    decision: str


def _check_consistent(a_batches: List[Batch], b_batches: List[Batch]) -> Batch:
    if not a_batches or not b_batches:
        raise ValueError("need at least one batch from each camera")
    ref = a_batches[0]
    for b in a_batches + b_batches:
        for f in ("section", "batch_cs", "q_cs", "p"):
            if getattr(b, f) != getattr(ref, f):
                raise ValueError(f"{b.path}: {f} differs from {ref.path}")
    for cam, bs in (("A", a_batches), ("B", b_batches)):
        if any(b.camera != cam for b in bs):
            raise ValueError(f"camera {cam} directory holds batches from another camera")
    return ref


def join(a_batches: List[Batch], b_batches: List[Batch], theta: int,
         window_cs: int) -> Tuple[List[Pair], Dict[str, int]]:
    """Pair B records with A records; return pairs (with decisions) and counts."""
    ref = _check_consistent(a_batches, b_batches)
    batch_cs, q_cs = ref.batch_cs, ref.q_cs
    window_slots = window_cs // batch_cs

    by_tag: Dict[str, List[RecRef]] = {}
    for bt in a_batches:  # slot order, so each list is sorted by slot
        for i, r in enumerate(bt.recs):
            by_tag.setdefault(r.tag, []).append(RecRef(bt, i))
    used = set()
    pairs: List[Pair] = []
    unmatched_b = dropped_window = 0

    for bt in b_batches:
        for j, r in enumerate(bt.recs):
            best: Optional[RecRef] = None
            too_old = False
            for tag in (r.tag, r.tag_prev):
                cands = by_tag.get(tag) if tag else None
                if not cands:
                    continue
                # latest A record uploaded no later than this B record
                k = bisect.bisect_right([c.slot for c in cands], bt.slot)
                for c in reversed(cands[:k]):
                    if id(c) in used:
                        continue
                    if bt.slot - c.slot > window_slots:
                        too_old = True
                        break
                    if best is None or c.slot > best.slot:
                        best = c
                    break
            if best is None:
                if too_old:
                    dropped_window += 1
                else:
                    unmatched_b += 1
                continue
            used.add(id(best))
            pairs.append(Pair(len(pairs), best, RecRef(bt, j),
                              classify(best.slot, bt.slot, theta, batch_cs, q_cs)))

    counts = {
        "a_records": sum(len(b.recs) for b in a_batches),
        "b_records": sum(len(b.recs) for b in b_batches),
        "pairs": len(pairs),
        "unmatched_a": sum(len(b.recs) for b in a_batches) - len(pairs),
        "unmatched_b": unmatched_b,
        "dropped_window": dropped_window,
        "certain_violation": sum(p.decision == "violation" for p in pairs),
        "certain_compliant": sum(p.decision == "compliant" for p in pairs),
        "he": sum(p.decision == "he" for p in pairs),
    }
    return pairs, counts


# ---- output -------------------------------------------------------------------

def _batch_id(b: Batch) -> str:
    return f"{b.camera}{b.slot}"


def _rel(path: Path, base: Path) -> str:
    try:
        return os.path.relpath(path.resolve(), base.resolve())
    except ValueError:  # different drives on Windows
        return str(path.resolve())


def write_outputs(out: Path, pairs: List[Pair], counts: Dict[str, int], theta: int,
                  r_max: int, p: int, params: Dict[str, object]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    he = [q for q in pairs if q.decision == "he"]
    with (out / "jobs.txt").open("w", encoding="ascii", newline="\n") as f:
        f.write(f"{JOBS_MAGIC}\np {p}\nr_max {r_max}\n")
        seen = {}
        for q in he:
            for ref in (q.a, q.b):
                seen.setdefault(_batch_id(ref.batch), ref.batch.path)
        for bid, path in sorted(seen.items()):
            f.write(f"batch {bid} {_rel(path, out)}\n")
        f.write("# pair <id> <A batch> <A index> <B batch> <B index> <theta>\n")
        for q in he:
            f.write(f"pair {q.pid} {_batch_id(q.a.batch)} {q.a.idx} "
                    f"{_batch_id(q.b.batch)} {q.b.idx} {theta}\n")
    with (out / "pairs.tsv").open("w", encoding="ascii", newline="\n") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(["pair_id", "a_batch", "a_idx", "b_batch", "b_idx", "a_slot", "b_slot",
                    "decision"])
        for q in pairs:
            w.writerow([q.pid, _rel(q.a.batch.path, out), q.a.idx, _rel(q.b.batch.path, out),
                        q.b.idx, q.a.slot, q.b.slot, q.decision])
    summary = {"params": params, "theta_units": theta, "r_max": r_max, "counts": counts}
    (out / "join_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m server.join", description=__doc__.split("\n\n")[0],
                                formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    p.add_argument("--a-batches", type=Path, required=True, help="camera A upload directory")
    p.add_argument("--b-batches", type=Path, required=True, help="camera B upload directory")
    p.add_argument("--section-km", default="5", help="section length (public)")
    p.add_argument("--limit-kmh", default="120", help="speed limit")
    p.add_argument("--tolerance-kmh", default="0", help="enforcement tolerance added to the limit")
    p.add_argument("--window-s", type=int, default=1800, help="W: max upload gap for a pair (D11c)")
    p.add_argument("--out", type=Path, required=True)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        a_batches, b_batches = read_dir(a.a_batches), read_dir(a.b_batches)
        ref = _check_consistent(a_batches, b_batches)
        theta = threshold_units(a.section_km, a.limit_kmh, a.tolerance_kmh, ref.q_cs)
        span = max_span(ref.batch_cs, ref.q_cs)
        if theta + 2 * span >= ref.p // 2 or a.window_s * 100 // ref.q_cs + 2 * span >= ref.p:
            raise ValueError("p * q too small for this threshold / window (D11b)")
        r_max = r_max_for(ref.p, ref.batch_cs, ref.q_cs)
        if r_max < 1:
            raise ValueError("p too small for Option A at this batch length")
        pairs, counts = join(a_batches, b_batches, theta, a.window_s * 100)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    params = {"section_km": a.section_km, "limit_kmh": a.limit_kmh,
              "tolerance_kmh": a.tolerance_kmh, "window_s": a.window_s,
              "batch_s": ref.batch_cs / 100, "q_s": ref.q_cs / 100, "p": ref.p}
    write_outputs(a.out, pairs, counts, theta, r_max, ref.p, params)
    print(f"join: {counts['pairs']} pairs ({counts['certain_violation']} certain violations, "
          f"{counts['certain_compliant']} certain compliant, {counts['he']} to HE); "
          f"{counts['unmatched_a']} A / {counts['unmatched_b']} B unmatched; "
          f"theta = {theta} units, r_max = {r_max}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
