"""Read RSU batch upload files (format v1, see rsu/README.md).

The server never decrypts anything here: it reads the clear header (slot,
nonce, p, ...), the Pasta ciphertext words, the linking tags and, only when
releasing evidence to the police, the sealed evidence strings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

MAGIC = "roadside-he-batch v1"
_INT_FIELDS = ("slot", "batch_cs", "upload_cs", "q_cs", "p", "nonce", "n")


@dataclass
class BatchRecord:
    tag: str
    tag_prev: Optional[str]          # None when the RSU wrote "-"
    evidence_b64: Optional[str] = None  # only loaded on request


@dataclass
class Batch:
    path: Path
    section: str
    camera: str
    slot: int
    batch_cs: int
    upload_cs: int
    q_cs: int
    p: int
    nonce: int
    ct: List[int] = field(default_factory=list)
    recs: List[BatchRecord] = field(default_factory=list)


def read_batch(path: Path, with_evidence: bool = False) -> Batch:
    path = Path(path)
    with path.open(encoding="ascii") as f:
        if f.readline().rstrip("\r\n") != MAGIC:
            raise ValueError(f"{path}: not a {MAGIC} file")
        hdr = {}
        for name in ("section", "camera") + _INT_FIELDS:
            parts = f.readline().split()
            if len(parts) != 2 or parts[0] != name:
                raise ValueError(f"{path}: expected '{name} <value>' header line")
            hdr[name] = parts[1]
        ct_line = f.readline().split()
        if not ct_line or ct_line[0] != "ct":
            raise ValueError(f"{path}: missing ct line")
        b = Batch(path=path, section=hdr["section"], camera=hdr["camera"],
                  **{k: int(hdr[k]) for k in _INT_FIELDS if k != "n"},
                  ct=[int(w) for w in ct_line[1:]])
        for line in f:
            if not line.strip():
                continue
            parts = line.rstrip("\r\n").split(" ", 3)
            if len(parts) != 4 or parts[0] != "rec":
                raise ValueError(f"{path}: bad rec line")
            b.recs.append(BatchRecord(tag=parts[1],
                                      tag_prev=None if parts[2] == "-" else parts[2],
                                      evidence_b64=parts[3] if with_evidence else None))
    n = int(hdr["n"])
    if len(b.ct) != n or len(b.recs) != n:
        raise ValueError(f"{path}: header says n={n}, found {len(b.ct)} words / {len(b.recs)} records")
    return b


def read_dir(directory: Path, with_evidence: bool = False) -> List[Batch]:
    """All batch_*.txt files in a directory, sorted by slot."""
    batches = [read_batch(p, with_evidence) for p in Path(directory).glob("batch_*.txt")]
    batches.sort(key=lambda b: b.slot)
    return batches
