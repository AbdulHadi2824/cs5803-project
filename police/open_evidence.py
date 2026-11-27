"""Police: open the sealed evidence the server forwarded and confirm each case.

Each ``evidence_<pair>.txt`` holds the two sealed boxes (camera A, camera B)
of one flagged pair. The police open them with their X25519 secret key,
check both photos show the same plate, and recompute the average speed from
the two clear timestamps. A pair whose speed is not above limit + tolerance
is reported as *rejected*: a false flag by S or DA would show up here.

Uses libsodium through ctypes (no Python packages). On WSL/Ubuntu:
``sudo apt install libsodium23`` (already there if the RSU builds).

    python -m police.open_evidence --keys keys --in police_in \\
        --section-km 5 --limit-kmh 120 --out violations.csv
"""

from __future__ import annotations

import argparse
import base64
import csv
import ctypes
import ctypes.util
import re
import sys
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import List, Optional, Sequence

SEALBYTES = 48  # crypto_box_SEALBYTES
EVIDENCE_MAGIC = b"roadside-he evidence v1"


@dataclass
class Evidence:
    plate: str
    t: str
    camera: str
    vehicle_class: str
    photo_bytes: int


def _libsodium():
    name = ctypes.util.find_library("sodium") or "libsodium.so.23"
    try:
        lib = ctypes.CDLL(name)
    except OSError as e:
        raise RuntimeError("libsodium not found (sudo apt install libsodium23)") from e
    if lib.sodium_init() < 0:
        raise RuntimeError("sodium_init failed")
    return lib


def unseal(lib, sealed: bytes, pk: bytes, sk: bytes) -> bytes:
    if len(sealed) < SEALBYTES:
        raise ValueError("sealed box too short")
    out = ctypes.create_string_buffer(len(sealed) - SEALBYTES)
    rc = lib.crypto_box_seal_open(out, sealed, ctypes.c_ulonglong(len(sealed)), pk, sk)
    if rc != 0:
        raise ValueError("sealed box failed to open (wrong key or tampered)")
    return out.raw


def parse_evidence(blob: bytes) -> Evidence:
    """Format written by rsu/cpp/roadside.cpp evidence_serialize."""
    head, sep, photo = blob.partition(b"\n\n")
    if not sep:
        raise ValueError("evidence: no header terminator")
    lines = head.split(b"\n")
    if lines[0] != EVIDENCE_MAGIC:
        raise ValueError("evidence: bad magic")
    kv = dict(line.decode("utf-8").split("=", 1) for line in lines[1:])
    if len(photo) != int(kv["photo_bytes"]):
        raise ValueError("evidence: photo length mismatch")
    return Evidence(kv["plate"], kv["t"], kv["camera"], kv["class"], len(photo))


def normalize_plate(plate: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", plate.upper())


def _read_key(path: Path) -> bytes:
    k = bytes.fromhex(path.read_text(encoding="ascii").split()[0])
    if len(k) != 32:
        raise ValueError(f"{path}: expected 32 bytes")
    return k


def open_all(keys: Path, in_dir: Path, section_km: str, limit_kmh: str,
             tolerance_kmh: str) -> List[dict]:
    lib = _libsodium()
    pk, sk = _read_key(keys / "police.pk"), _read_key(keys / "police.sk")
    limit = Fraction(limit_kmh) + Fraction(tolerance_kmh)
    rows = []
    files = sorted(in_dir.glob("evidence_*.txt"), key=lambda p: int(p.stem.split("_")[1]))
    for path in files:
        ev = {}
        for line in path.read_text(encoding="ascii").splitlines():
            cam, b64 = line.split(" ", 1)
            ev[cam] = parse_evidence(unseal(lib, base64.b64decode(b64), pk, sk))
        a, b = ev["A"], ev["B"]
        if (a.camera, b.camera) != ("A", "B"):
            raise ValueError(f"{path}: evidence from the wrong cameras")
        travel = Fraction(b.t) - Fraction(a.t)
        speed = Fraction(section_km) * 3600 / travel if travel > 0 else None
        same_plate = normalize_plate(a.plate) == normalize_plate(b.plate)
        confirmed = same_plate and speed is not None and speed > limit
        rows.append({
            "pair_id": path.stem.split("_")[1],
            "plate": a.plate,
            "plate_b": b.plate,
            "vehicle_class": a.vehicle_class,
            "t_a": a.t,
            "t_b": b.t,
            "travel_s": f"{float(travel):.2f}",
            "speed_kmh": "" if speed is None else f"{float(speed):.2f}",
            "confirmed": int(confirmed),
        })
    return rows


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m police.open_evidence",
                                 description=__doc__.split("\n\n")[0])
    ap.add_argument("--keys", type=Path, required=True, help="directory with police.pk / police.sk")
    ap.add_argument("--in", dest="in_dir", type=Path, required=True,
                    help="server.release output directory")
    ap.add_argument("--section-km", default="5")
    ap.add_argument("--limit-kmh", default="120")
    ap.add_argument("--tolerance-kmh", default="0")
    ap.add_argument("--out", type=Path, required=True, help="violations CSV")
    a = ap.parse_args(argv)
    try:
        rows = open_all(a.keys, a.in_dir, a.section_km, a.limit_kmh, a.tolerance_kmh)
    except (ValueError, RuntimeError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    fields = ["pair_id", "plate", "plate_b", "vehicle_class", "t_a", "t_b", "travel_s",
              "speed_kmh", "confirmed"]
    with a.out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    ok = sum(r["confirmed"] for r in rows)
    print(f"police: opened {len(rows)} cases, {ok} confirmed, {len(rows) - ok} rejected "
          f"-> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
