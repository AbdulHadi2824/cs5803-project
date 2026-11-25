"""Embed a benchmark summary into the RSU report page.

    python -m experiments.make_rsu_report --data results/rsu_bench_laptop.json \
        --out results/rsu_report.html
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

TEMPLATE = Path(__file__).resolve().parent / "report" / "rsu_report.template.html"


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    data = json.loads(a.data.read_text(encoding="utf-8"))
    html = TEMPLATE.read_text(encoding="utf-8")
    payload = json.dumps(data, separators=(",", ":")).replace("</", "<\\/")
    if "/*DATA*/null" not in html:
        print("error: template has no /*DATA*/ placeholder", file=sys.stderr)
        return 2
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(html.replace("/*DATA*/null", payload), encoding="utf-8")
    print(f"wrote {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
