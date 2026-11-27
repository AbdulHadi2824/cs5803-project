"""Server S, last step: combine its own certain decisions with the decryption
authority's bits, forward sealed evidence for violations to the police, and
drop everything else (PROJECT_REFERENCE §6, retention).

Inputs: the join output (pairs.tsv), server_violation's he_map.tsv and DA's
decisions file ("<result> <slot> <bit>" lines).

Output in --out:

    evidence_<pair_id>.txt   two lines, "A <sealed b64>" and "B <sealed b64>"
    release_summary.json     counts; which pair ids were forwarded

S cannot open the evidence; it only copies the sealed boxes.

    python -m server.release --join join --he he --decisions decisions.txt --out police_in
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from server.batchfile import read_batch


def read_pairs(join_dir: Path) -> List[Dict[str, str]]:
    with (join_dir / "pairs.tsv").open(encoding="ascii", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def read_he_bits(he_dir: Path, decisions: Path) -> Dict[int, int]:
    """pair_id -> DA bit, checking that every HE pair got exactly one bit."""
    slot_to_pair: Dict[Tuple[int, int], int] = {}
    with (he_dir / "he_map.tsv").open(encoding="ascii", newline="") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            slot_to_pair[(int(row["result"]), int(row["slot"]))] = int(row["pair_id"])
    bits: Dict[int, int] = {}
    with decisions.open(encoding="ascii") as f:
        for line in f:
            if not line.strip():
                continue
            k, slot, bit = (int(x) for x in line.split())
            pid = slot_to_pair.get((k, slot))
            if pid is None:
                raise ValueError(f"DA decided result {k} slot {slot}, which S never asked about")
            if pid in bits or bit not in (0, 1):
                raise ValueError(f"bad or duplicate decision for pair {pid}")
            bits[pid] = bit
    missing = set(slot_to_pair.values()) - set(bits)
    if missing:
        raise ValueError(f"DA returned no decision for {len(missing)} HE pairs")
    return bits


def release(join_dir: Path, he_dir: Optional[Path], decisions: Optional[Path],
            out: Path) -> Dict[str, object]:
    pairs = read_pairs(join_dir)
    he_pairs = {int(p["pair_id"]) for p in pairs if p["decision"] == "he"}
    bits = read_he_bits(he_dir, decisions) if he_pairs else {}
    if set(bits) != he_pairs:
        raise ValueError("HE decisions do not cover exactly the HE pairs")

    flagged = [p for p in pairs
               if p["decision"] == "violation"
               or (p["decision"] == "he" and bits[int(p["pair_id"])] == 1)]

    # Read each needed batch once, with evidence.
    want: Dict[Path, set] = {}
    for p in flagged:
        for cam in ("a", "b"):
            want.setdefault(join_dir / p[f"{cam}_batch"], set()).add(int(p[f"{cam}_idx"]))
    evidence: Dict[Tuple[Path, int], str] = {}
    for path, idxs in want.items():
        b = read_batch(path, with_evidence=True)
        for i in idxs:
            evidence[(path, i)] = b.recs[i].evidence_b64

    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("evidence_*.txt"):
        old.unlink()
    for p in flagged:
        a = evidence[(join_dir / p["a_batch"], int(p["a_idx"]))]
        b = evidence[(join_dir / p["b_batch"], int(p["b_idx"]))]
        (out / f"evidence_{p['pair_id']}.txt").write_text(f"A {a}\nB {b}\n", encoding="ascii")

    summary = {
        "pairs": len(pairs),
        "forwarded": len(flagged),
        "forwarded_certain": sum(p["decision"] == "violation" for p in flagged),
        "forwarded_he": sum(p["decision"] == "he" for p in flagged),
        "deleted_compliant": len(pairs) - len(flagged),
        "forwarded_pair_ids": [int(p["pair_id"]) for p in flagged],
    }
    (out / "release_summary.json").write_text(json.dumps(summary, indent=2) + "\n",
                                              encoding="utf-8")
    return summary


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m server.release", description=__doc__.split("\n\n")[0])
    ap.add_argument("--join", type=Path, required=True, help="server.join output directory")
    ap.add_argument("--he", type=Path, help="server_violation output directory (he_map.tsv)")
    ap.add_argument("--decisions", type=Path, help="DA decisions file")
    ap.add_argument("--out", type=Path, required=True, help="directory handed to the police")
    a = ap.parse_args(argv)
    try:
        s = release(a.join, a.he, a.decisions, a.out)
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"release: {s['forwarded']} violations forwarded to police "
          f"({s['forwarded_certain']} from batch timing, {s['forwarded_he']} from HE); "
          f"{s['deleted_compliant']} compliant pairs deleted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
