"""Constrained-device benchmark of the RSU client on a Linux laptop (WSL2).

Until we have a Raspberry Pi and a power meter, this emulates a weaker,
memory-limited roadside unit with Linux cgroups (via ``systemd-run --scope``):

* **one core only** (``AllowedCPUs``): the RSU code is single-threaded anyway;
* **CPU throttling** (``CPUQuota`` = 100, 50, 25, 10, 5, 2 %): the process gets
  that share of one laptop core, i.e. a core 1x, 2x, 4x, 10x, 20x, 50x slower
  (Pi 4 is roughly 6-8x and Pi Zero 2 W roughly 35-60x slower single-core;
  see docs/rsu_constrained_eval.md);
* **memory caps** (``MemoryMax``, swap off): find the smallest RAM in which the
  client still runs, versus the BFV-on-device baseline.

Workloads: a synthetic city rush-hour trace at one camera, run in three modes:
``plain`` (no privacy), ``hhe`` (our design), and the ``bfv`` baseline
(``rsu_bfv_bench``: timestamps encrypted with BFV on the device).

Energy cannot be measured on the laptop; ``docs/rsu_constrained_eval.md``
turns these numbers into a projection with cited constants.

Run inside WSL (needs root for systemd-run scopes):

    python3 -m experiments.run_rsu_bench --build ~/roadside-build/rsu \
        --work ~/roadside-runs/bench --out results/rsu_bench_laptop.json
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence

REPO = Path(__file__).resolve().parents[1]

CPU_QUOTAS = [100, 50, 25, 10, 5, 2]        # % of one laptop core (2 % ~ Pi Zero 2 W)
MEM_CAPS_MB = [256, 64, 32, 16, 8, 4]           # MemoryMax
BFV_NS = [4096, 8192, 16384]


def sh(cmd: Sequence[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(list(cmd), capture_output=True, text=True, **kw)


def constrained(cmd: Sequence[str], quota: Optional[int] = None,
                mem_mb: Optional[int] = None, cpu: int = 0) -> List[str]:
    props = [f"AllowedCPUs={cpu}"]
    if quota is not None and quota < 100:
        props.append(f"CPUQuota={quota}%")
    if mem_mb is not None:
        props += [f"MemoryMax={mem_mb}M", "MemorySwapMax=0"]
    out = ["systemd-run", "--scope", "--quiet"]
    for p in props:
        out += ["-p", p]
    return out + ["--"] + list(cmd)


def run_json(cmd: List[str], json_path: Path) -> Optional[dict]:
    json_path.unlink(missing_ok=True)
    t0 = time.monotonic()
    r = sh(cmd)
    wall = time.monotonic() - t0
    if r.returncode != 0 or not json_path.exists():
        return {"ok": False, "returncode": r.returncode, "stderr": r.stderr.strip()[-300:],
                "outer_wall_s": wall}
    d = json.loads(json_path.read_text())
    d["ok"] = True
    d["outer_wall_s"] = wall
    return d


def make_workload(work: Path, build: Path, lanes: int, flow: float, duration: float,
                  seed: int) -> Dict[str, object]:
    work.mkdir(parents=True, exist_ok=True)
    trace = work / "rush.csv"
    py = sys.executable
    sh([py, "-m", "traffic.generate_trace", "--lanes", str(lanes), "--flow", str(flow),
        "--duration", str(duration), "--seed", str(seed), "--truck-fraction", "0.1",
        "--out", str(trace), "--quiet"], cwd=REPO, check=True)
    sh([py, "-m", "rsu.capture_sim", "--trace", str(trace), "--out-dir", str(work)],
       cwd=REPO, check=True)
    sh([str(build / "rsu_keygen"), "--out", str(work / "keys")], check=True)
    n = sum(1 for _ in open(work / "camera_A.csv")) - 1
    return {"lanes": lanes, "flow_veh_h_lane": flow, "duration_s": duration, "seed": seed,
            "records_camera_A": n, "demand_veh_s": n / duration}


def bench_rsu(build: Path, work: Path, mode: str, quota: Optional[int],
              mem_mb: Optional[int]) -> Optional[dict]:
    j = work / f"sum_{mode}.json"
    cmd = [str(build / "encrypt_record"), "--camera", "A", "--in", str(work / "camera_A.csv"),
           "--keys", str(work / "keys"), "--out", str(work / f"out_{mode}"),
           "--mode", mode, "--write", "0", "--json", str(j)]
    return run_json(constrained(cmd, quota, mem_mb), j)


def bench_bfv(build: Path, work: Path, n: int, records: int, quota: Optional[int],
              mem_mb: Optional[int]) -> Optional[dict]:
    j = work / f"sum_bfv_{n}.json"
    cmd = [str(build / "rsu_bfv_bench"), "--n", str(n), "--records", str(records),
           "--batches", "30", "--json", str(j)]
    return run_json(constrained(cmd, quota, mem_mb), j)


def median_runs(runs: List[dict], keys: Sequence[str]) -> dict:
    ok = [r for r in runs if r.get("ok")]
    if not ok:
        return {"ok": False, "error": runs[-1]}
    out = dict(ok[0])
    for k in keys:
        if k in ok[0]:
            out[k] = statistics.median(r[k] for r in ok)
    out["reps"] = len(ok)
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--build", type=Path, required=True, help="CMake build dir of rsu/cpp")
    ap.add_argument("--work", type=Path, required=True, help="scratch dir (Linux filesystem)")
    ap.add_argument("--out", type=Path, required=True, help="summary JSON to write")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--lanes", type=int, default=3)
    ap.add_argument("--flow", type=float, default=2000.0, help="veh/h/lane (rush hour)")
    ap.add_argument("--duration", type=float, default=900.0, help="trace length, s")
    a = ap.parse_args(argv)
    if os.geteuid() != 0:
        print("note: systemd-run scopes usually need root in WSL", file=sys.stderr)

    a.build = a.build.expanduser()
    a.work = a.work.expanduser()
    wl = make_workload(a.work, a.build, a.lanes, a.flow, a.duration, seed=2026)
    print(f"workload: {wl}")
    per_batch = round(wl["demand_veh_s"] * 60)  # records per 60 s batch at this demand

    rsu_keys = ["wall_s", "outer_wall_s", "cpu_user_s", "cpu_sys_s", "tag_us", "pasta_us",
                "seal_us", "peak_rss_kib"]
    bfv_keys = ["encrypt_us_per_batch", "peak_rss_kib", "outer_wall_s"]
    results: Dict[str, list] = {"cpu_sweep": [], "mem_sweep": [], "bfv": [], "bfv_mem": []}

    for quota in CPU_QUOTAS:
        for mode in ("plain", "hhe"):
            runs = [bench_rsu(a.build, a.work, mode, quota, None) for _ in range(a.reps)]
            m = median_runs(runs, rsu_keys)
            m.update({"quota_pct": quota, "mode": mode})
            results["cpu_sweep"].append(m)
            print(f"cpu {quota:3d}% {mode:5s}: wall {m.get('wall_s', float('nan')):.2f} s")

    for mem in MEM_CAPS_MB:
        for mode in ("plain", "hhe"):
            m = median_runs([bench_rsu(a.build, a.work, mode, None, mem)], rsu_keys)
            m.update({"mem_mb": mem, "mode": mode})
            results["mem_sweep"].append(m)
            print(f"mem {mem:3d} MB {mode:5s}: ok={m.get('ok')}")

    for n in BFV_NS:
        for quota in (100, 10):
            runs = [bench_bfv(a.build, a.work, n, per_batch, quota, None) for _ in range(a.reps)]
            m = median_runs(runs, bfv_keys)
            m.update({"quota_pct": quota})
            results["bfv"].append(m)
            print(f"bfv N={n} {quota}%: ok={m.get('ok')}")
        for mem in MEM_CAPS_MB:
            m = median_runs([bench_bfv(a.build, a.work, n, per_batch, None, mem)], bfv_keys)
            m.update({"n": n, "mem_mb": mem})
            results["bfv_mem"].append(m)

    lscpu = sh(["lscpu"]).stdout
    cpu_model = next((l.split(":", 1)[1].strip() for l in lscpu.splitlines()
                      if l.startswith("Model name")), platform.processor())
    summary = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "host": {"cpu": cpu_model, "kernel": platform.release(),
                 "note": "WSL2 on Windows 11; constraints via cgroup v2 (systemd-run scope)"},
        "workload": wl, "records_per_batch": per_batch,
        "cpu_quotas_pct": CPU_QUOTAS, "mem_caps_mb": MEM_CAPS_MB, "reps": a.reps,
        **results,
    }
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(summary, indent=1))
    print(f"wrote {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
