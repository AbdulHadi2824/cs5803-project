# Design decisions

One line per decision: what we chose and why. Newest at the bottom of each
section. Mark anything provisional as **(provisional)** and revisit it.

## Week 1 (2026-11-22)

### HHE library / stack

| # | Decision | Reason |
|---|---|---|
| D1 | Primary Pasta implementation: **IAIK `hybrid-HE-framework`** (C++, MIT, Graz University of Technology). | Only implementation by the Pasta authors; has Pasta-3/4 **and** Pastav2-3/4 with Pasta→BFV transciphering in SEAL plus KATs. |
| D2 | HE backend: **Microsoft SEAL 3.7.3 BFV** (as pinned by the framework), not OpenFHE. | No public Pasta→OpenFHE port found; SEAL Pasta-3 KATs pass end to end on our machine (6.1 s/block at N=16384, t=65537); see docs/hhe_implementations.md. |
| D3 | Lattigo/Go route (`fedejinich/hhego`) rejected as primary. | No licence file, Pasta only (no Pastav2), Lattigo v4 pseudo-version, last pushed 2023-11, built for a blockchain PoC. |
| D4 | HHE Land (ePrint 2025/071, Go/Lattigo) kept as a **cross-check**, not a dependency. | Paper says the code is public, but we could not retrieve its GitHub URL (ePrint PDF returned 403); get the PDF manually. |
| D5 | `pasta-subgroup-packing` (HElib/BGV) noted as **reference for batching** only. | BGV not BFV, no top-level licence for its own code, but its packing results matter for server throughput (§8.2). |
| D6 | Build and run HE code in **WSL2 Ubuntu 24.04**, not native Windows. | Framework is "developed and tested on Linux (and WSL2)"; also the closest match to the Raspberry Pi OS target. |
| D7 | Start with **Pasta-3** (3 rounds) for the end-to-end path; benchmark Pasta-4 and Pastav2 later. | Pasta-3 has the lowest multiplicative depth; Pastav2 claims same SEAL runtime, so it mainly helps the RSU side (plain speed). |
| D8 | Compiled components (`encrypt_record`, `transcipher`, `violation`, `decrypt_result`) will be **C++**; placeholders only for now. | Follows D1/D2: one language across the HE path; no stubs created in a language we may drop. |
| D9 | Pin framework commit `dafd7e7` plus our one-line `#include <array>` patch to `ciphers/common/utils.h`. | Upstream does not build on GCC 13; pinning keeps the measured numbers reproducible. |
| D10 | Build only the `pasta*` targets; do not run the N=65536 KATs on laptops/WSL. | The full `make` hits the GCC 13 error, and the N=65536 KAT needed > 7.5 GB RAM (OOM-killed). |
| D11 | Plaintext modulus / timestamp encoding: **resolved 2026-11-24, see D11a–D11g below** and [timestamp_encoding.md](timestamp_encoding.md). | t = 65537 is 5× faster than a 33-bit t, but absolute 0.01 s timestamps overflow it in ~11 min. |

### Repo

| # | Decision | Reason |
|---|---|---|
| R1 | Repo root is this folder (no extra `roadside-he/` level). | The git repo already exists here; nesting adds nothing. |
| R2 | Vendor nothing: the IAIK framework is cloned outside the repo (`~/hhe-eval` in WSL). | Keeps our repo small and licences separate; we pin the commit in this log instead. |
| R3 | Python stubs raise `NotImplementedError`; C++ parts are READMEs only. | Week 1 scope says no violation logic; stubs show the layout without pretending to work. |
| R4 | Tests use stdlib `unittest` under `tests/`. | No dependencies to install on the Pi or a teammate's machine. |
| R5 | Generated traces (`*.csv`, `*.meta.json`) are gitignored; the seed in the metadata reproduces them. | Traces are large and fully determined by (config, seed). |

### Traffic generator (`traffic/generate_trace.py`)

| # | Decision | Reason |
|---|---|---|
| T1 | Standard library only (`random`, `csv`, `json`, `argparse`). | Runs anywhere, including the Pi, with no installs. |
| T2 | Arrivals: per-lane Poisson with a shifted-exponential headway (min headway, default 1.0 s). | Keeps the requested mean flow but stops impossible sub-second gaps in one lane; `--min-headway 0` gives pure Poisson. |
| T3 | Defaults: 2 lanes, 1800 veh/h/lane, 5 km, 120 km/h, 5 % violators, 1 h. | Mid-range of the plan in PROJECT_REFERENCE §7.3 (M-2 style). Flow numbers still **[VERIFY]** against a traffic-engineering source. |
| T4 | Violator label is drawn first (Bernoulli), then speed is drawn conditionally. | Gives an exact, controllable violator fraction and a ground-truth label for correctness tests. |
| T5 | Compliant speeds: truncated normal, mean 0.90·limit, sd 8 km/h; violators: limit + margin + Exp(mean 12 km/h), capped at 220. | Simple, tunable shapes; all are CLI flags. Not calibrated to real data yet. |
| T6 | No speed within `--margin-kmh` (default 1) of a limit; config validation enforces that the travel-time gap exceeds 2× the timestamp resolution. | Rounding cannot flip a label, so the plaintext ground truth is unambiguous for later correctness checks (§8.3). |
| T7 | Constant speed over the section; `t_b = t_a + L / v`. | Section control only sees the average; intra-section dynamics are irrelevant to the crypto. |
| T8 | Timestamps are seconds since trace start, rounded to 0.01 s. | Matches the resolution Rass et al. assume, so the baseline uses the same data. |
| T9 | Optional vehicle classes (car / truck) with separate limits; trucks off by default. | Needed for the per-class flexibility demo (§8.5) without a later format change. |
| T10 | Optional `--exit-fraction` / `--entry-fraction` vehicles seen by only one camera; they are never violators. | Lets the server join be tested on unmatched records. |
| T11 | Plates: unique synthetic Pakistani-format strings (`LEA-1234`, `ICT-AB-123`). | §7.3; uniqueness keeps the tag join unambiguous inside one trace. |
| T12 | Output = one ground-truth CSV row per vehicle + a `.meta.json` with full config, seed and summary. | One source of truth; `rsu/capture_sim.py` will split it into per-camera views later. If `--seed` is omitted a random one is drawn and recorded. |
| T13 | The generator does not implement the violation check. | Week 1 scope. `is_violator` is the drawn label, and the threshold travel time is only reported in the summary. |

## Week 2 (2026-11-24)

### Timestamp encoding and plaintext modulus (resolves D11)

Full reasoning and numbers: [timestamp_encoding.md](timestamp_encoding.md).

| # | Decision | Reason |
|---|---|---|
| D11a | Timestamp resolution on the encrypted path: **0.1 s**. Traces keep 0.01 s as ground truth; the RSU quantises. | One unit ≈ 0.08 km/h at the threshold; 1 km/h ≈ 1.24 s. 0.01 s only costs range. |
| D11b | Encode each timestamp as **one word `τ = round(t/q) mod p`** on a free-running clock; the server uses only `τ_B − τ_A mod p`. | Exact for any gap < p·q (109 min at p = 65537); no epoch resets, no multi-word split. |
| D11c | S drops pairs with an observed upload gap > **W = 30 min** as compliant, without HE. | Bounds the gap well below p·q; S already sees upload timing. |
| D11d | **p = 65537, N = 16384** for weeks 2–3 (Option A end to end). | Measured: 33-bit p at N = 16384 runs out of noise (budget 0 after round 3, KAT fails), so 33-bit forces N = 32768 (~4.8× slower). |
| D11e | RSUs upload in **batches (B = 60 s or 128 records, provisional)**; S decides certain pairs from batch timing and sends only uncertain ones to HE. | Per-record uploads would leak travel time to S; batching bounds both the leak and the HE input range (|x| < 2B/q). |
| D11f | Option A at p = 65537 is a **stepping stone with documented leakage** (r ≤ 27 at B = 60 s); never claim it private. | B × r ≈ p·q/4: masking headroom is tiny at 17 bits. |
| D11g | Final p is chosen when Option B starts (week 6): **prefer p = 65537 at N = 32768** (525 bits left after transciphering), fallback 33-bit. Keep p a build parameter in RSU code. **(provisional)** | Option B leaks 1 bit to DA regardless of p, so 33-bit only helps Option A; the depth-11 fit is [VERIFY]. |
