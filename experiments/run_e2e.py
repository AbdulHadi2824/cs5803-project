"""End-to-end run of the whole pipeline, checked against the trace's ground truth.

    trace -> capture_sim -> RSU A/B (encrypt_record)
          -> server.join -> server_violation (Pasta->BFV, Option A)
          -> DA decrypt_result -> server.release -> police.open_evidence

Every party gets only its own key directory:

    keys/    provisioning output (section, Pasta and police keys; RSUs, police)
    da/      BFV secret key (DA only)
    server/  BFV public, relinearisation and Galois keys + BFV.Enc(Pasta key)

Passes iff the police confirm exactly the ground-truth violators that both
cameras saw, and reject nothing. Writes a JSON summary with timings.

Run inside WSL with the top-level CMake build:

    python3 -m experiments.run_e2e --build ~/roadside-build/all --work ~/roadside-runs/e2e \
        --out results/e2e_laptop.json

Keep --work outside OneDrive: the server's Galois keys are several hundred MB.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence

REPO = Path(__file__).resolve().parents[1]


def run(step: str, cmd: List[str], timings: Dict[str, float]) -> str:
    t = time.perf_counter()
    r = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
    timings[step] = round(time.perf_counter() - t, 3)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(f"step '{step}' failed: {' '.join(map(str, cmd))}")
    out = r.stdout.strip()
    print(f"[{step:>9} {timings[step]:7.1f} s] {out.splitlines()[-1] if out else ''}")
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m experiments.run_e2e",
                                 description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    ap.add_argument("--build", type=Path, default=Path.home() / "roadside-build/all")
    ap.add_argument("--work", type=Path, default=Path.home() / "roadside-runs/e2e")
    ap.add_argument("--duration", type=float, default=300, help="trace length, s")
    ap.add_argument("--lanes", type=int, default=2)
    ap.add_argument("--flow", type=float, default=1800, help="veh/h/lane")
    ap.add_argument("--violator-fraction", type=float, default=0.1)
    ap.add_argument("--exit-fraction", type=float, default=0.02)
    ap.add_argument("--entry-fraction", type=float, default=0.02)
    ap.add_argument("--section-km", default="5")
    ap.add_argument("--limit-kmh", default="120")
    ap.add_argument("--batch-s", default="60")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--threads", type=int, default=0, help="server threads (0 = all cores)")
    ap.add_argument("--out", type=Path, help="write the JSON summary here")
    a = ap.parse_args(argv)

    py = sys.executable
    b = a.build
    w = a.work
    if w.exists():
        shutil.rmtree(w)
    w.mkdir(parents=True)
    t: Dict[str, float] = {}

    # Single limit for now: the server cannot see vehicle class yet (S7),
    # so the trace has no trucks.
    run("trace", [py, "-m", "traffic.generate_trace", "--lanes", str(a.lanes),
                  "--flow", str(a.flow), "--duration", str(a.duration),
                  "--section-km", a.section_km, "--limit-kmh", a.limit_kmh,
                  "--truck-fraction", "0", "--violator-fraction", str(a.violator_fraction),
                  "--exit-fraction", str(a.exit_fraction),
                  "--entry-fraction", str(a.entry_fraction), "--seed", str(a.seed),
                  "--quiet", "--out", str(w / "trace.csv")], t)
    run("capture", [py, "-m", "rsu.capture_sim", "--trace", str(w / "trace.csv"),
                    "--out-dir", str(w)], t)
    run("rsu_keys", [str(b / "rsu/cpp/rsu_keygen"), "--out", str(w / "keys")], t)
    run("da_keys", [str(b / "authority/cpp/da_keygen"), "--da", str(w / "da"),
                    "--server", str(w / "server")], t)
    run("provision", [str(b / "server/cpp/encrypt_pasta_key"), "--rsu-keys", str(w / "keys"),
                      "--server", str(w / "server")], t)
    for cam in ("A", "B"):
        run(f"rsu_{cam}", [str(b / "rsu/cpp/encrypt_record"), "--camera", cam,
                           "--in", str(w / f"camera_{cam}.csv"), "--keys", str(w / "keys"),
                           "--batch-s", a.batch_s, "--out", str(w / f"up_{cam}")], t)
    run("join", [py, "-m", "server.join", "--a-batches", str(w / "up_A"),
                 "--b-batches", str(w / "up_B"), "--section-km", a.section_km,
                 "--limit-kmh", a.limit_kmh, "--out", str(w / "join")], t)
    join_summary = json.loads((w / "join" / "join_summary.json").read_text())
    if join_summary["counts"]["he"]:
        run("server_he", [str(b / "server/cpp/server_violation"), "--server", str(w / "server"),
                          "--jobs", str(w / "join" / "jobs.txt"), "--out", str(w / "he"),
                          "--threads", str(a.threads)], t)
        run("da", [str(b / "authority/cpp/decrypt_result"), "--da", str(w / "da"),
                   "--in", str(w / "he"), "--out", str(w / "decisions.txt")], t)
        release_args = ["--he", str(w / "he"), "--decisions", str(w / "decisions.txt")]
    else:
        release_args = []
    run("release", [py, "-m", "server.release", "--join", str(w / "join"), *release_args,
                    "--out", str(w / "police_in")], t)
    run("police", [py, "-m", "police.open_evidence", "--keys", str(w / "keys"),
                   "--in", str(w / "police_in"), "--section-km", a.section_km,
                   "--limit-kmh", a.limit_kmh, "--out", str(w / "violations.csv")], t)

    # ---- check against ground truth ----
    with (w / "trace.csv").open(newline="") as f:
        trace = list(csv.DictReader(f))
    truth = {r["plate"] for r in trace
             if r["is_violator"] == "1" and r["passes_a"] == "1" and r["passes_b"] == "1"}
    with (w / "violations.csv").open(newline="") as f:
        police = list(csv.DictReader(f))
    confirmed = {r["plate"] for r in police if r["confirmed"] == "1"}
    rejected = [r for r in police if r["confirmed"] != "1"]
    false_neg = sorted(truth - confirmed)
    false_pos = sorted(confirmed - truth)
    ok = not false_neg and not false_pos and not rejected

    server_stats = {}
    if (w / "he" / "server_stats.json").exists():
        server_stats = json.loads((w / "he" / "server_stats.json").read_text())
    release = json.loads((w / "police_in" / "release_summary.json").read_text())
    summary = {
        "ok": ok,
        "host": {"machine": platform.machine(), "cpus": os.cpu_count(),
                 "python": platform.python_version()},
        "trace": {"duration_s": a.duration, "lanes": a.lanes, "flow_veh_h_lane": a.flow,
                  "violator_fraction": a.violator_fraction, "seed": a.seed,
                  "vehicles": len(trace), "violators_seen_by_both": len(truth)},
        "join": join_summary,
        "server_he": server_stats,
        "release": {k: v for k, v in release.items() if k != "forwarded_pair_ids"},
        "police": {"opened": len(police), "confirmed": len(confirmed), "rejected": len(rejected)},
        "errors": {"false_negatives": false_neg, "false_positives": false_pos},
        "timings_s": t,
        "server_key_bytes": {p.name: p.stat().st_size for p in sorted((w / "server").iterdir())},
    }
    if a.out:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps(summary, indent=2) + "\n")
    c = join_summary["counts"]
    print(f"\nground truth: {len(truth)} violators seen by both cameras; "
          f"police confirmed {len(confirmed)}, rejected {len(rejected)}")
    print(f"  of {c['pairs']} pairs: {c['certain_violation']} certain violation, "
          f"{c['certain_compliant']} certain compliant, {c['he']} decided under HE")
    print("PASS" if ok else f"FAIL: missed {false_neg}, wrongly flagged {false_pos}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
