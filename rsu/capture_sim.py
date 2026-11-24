"""Split a ground-truth trace into the two per-camera capture streams.

Each camera only sees its own passages: (plate, time, vehicle class) plus a
photo. We do not build ANPR, so the plate string is taken as given and the
photo is represented by its size only; ``encrypt_record`` fills that many
random bytes, which costs the same to encrypt as a real JPEG crop.

Output (one CSV per camera, sorted by time):

    vehicle_id,plate,vehicle_class,t,photo_bytes

``vehicle_id`` is ground truth for verification only; the RSU never uses it.
``t`` is copied verbatim from the trace (0.01 s strings) so no float rounding
happens here; the RSU quantises to the encrypted-path resolution (D11a).

    python -m rsu.capture_sim --trace traffic/traces/demo.csv --out-dir runs/demo
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence

FIELDS = ["vehicle_id", "plate", "vehicle_class", "t", "photo_bytes"]


def split_trace(rows: List[Dict[str, str]], photo_min_kb: int, photo_max_kb: int,
                seed: int) -> Dict[str, List[Dict[str, str]]]:
    """Return {"A": [...], "B": [...]} capture rows, each sorted by time."""
    if not 0 < photo_min_kb <= photo_max_kb:
        raise ValueError("need 0 < photo_min_kb <= photo_max_kb")
    rng = random.Random(seed)
    cams: Dict[str, List[Dict[str, str]]] = {"A": [], "B": []}
    for r in rows:
        for cam, flag, tcol in (("A", "passes_a", "t_a"), ("B", "passes_b", "t_b")):
            if r[flag] != "1":
                continue
            cams[cam].append({
                "vehicle_id": r["vehicle_id"],
                "plate": r["plate"],
                "vehicle_class": r["vehicle_class"],
                "t": r[tcol],
                "photo_bytes": str(rng.randint(photo_min_kb * 1024, photo_max_kb * 1024)),
            })
    for recs in cams.values():
        recs.sort(key=lambda x: (float(x["t"]), int(x["vehicle_id"])))
    return cams


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m rsu.capture_sim",
        description="Split a trace CSV into camera_A.csv and camera_B.csv.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    p.add_argument("--trace", type=Path, required=True, help="trace CSV from traffic.generate_trace")
    p.add_argument("--out-dir", type=Path, required=True)
    p.add_argument("--photo-min-kb", type=int, default=50, help="smallest evidence photo, KiB")
    p.add_argument("--photo-max-kb", type=int, default=200, help="largest evidence photo, KiB")
    p.add_argument("--seed", type=int, default=None,
                   help="photo-size RNG seed (default: the trace seed from .meta.json, else 0)")
    return p


def _default_seed(trace: Path) -> int:
    meta = trace.with_suffix(".meta.json")
    try:
        return int(json.loads(meta.read_text(encoding="utf-8"))["config"]["seed"])
    except (OSError, KeyError, ValueError, TypeError):
        return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    a = build_parser().parse_args(argv)
    seed = a.seed if a.seed is not None else _default_seed(a.trace)
    with a.trace.open(newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    try:
        cams = split_trace(rows, a.photo_min_kb, a.photo_max_kb, seed)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    a.out_dir.mkdir(parents=True, exist_ok=True)
    for cam, recs in cams.items():
        path = a.out_dir / f"camera_{cam}.csv"
        with path.open("w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
            w.writeheader()
            w.writerows(recs)
        print(f"wrote {path} ({len(recs)} records)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
