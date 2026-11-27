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
| D11e | RSUs upload in **batches (B = 60 s, provisional; the 128-record flush is dropped, see E5)**; S decides certain pairs from batch timing and sends only uncertain ones to HE. | Per-record uploads would leak travel time to S; batching bounds both the leak and the HE input range (|x| < 2B/q). |
| D11f | Option A at p = 65537 is a **stepping stone with documented leakage** (r ≤ 27 at B = 60 s); never claim it private. | B × r ≈ p·q/4: masking headroom is tiny at 17 bits. |
| D11g | Final p is chosen when Option B starts (week 6): **prefer p = 65537 at N = 32768** (525 bits left after transciphering), fallback 33-bit. Keep p a build parameter in RSU code. **(provisional)** | Option B leaks 1 bit to DA regardless of p, so 33-bit only helps Option A; the depth-11 fit is [VERIFY]. |

### RSU client (`rsu/capture_sim.py`, `rsu/cpp/`)

| # | Decision | Reason |
|---|---|---|
| E1 | Evidence = one **libsodium sealed box** (X25519 + XSalsa20-Poly1305) per record, under the police public key. libsodium also provides HMAC and randomness. | One small, audited dependency for everything; packaged on Ubuntu and Raspberry Pi OS. |
| E2 | `tag = HMAC-SHA256(HMAC-SHA256(k_section, "roadside-he/epoch-key/v1" ‖ epoch), normalized_plate)`; epoch = 1 day; plate normalised to upper-case `[A-Z0-9]`. | Per-section, per-epoch keys as in §6.1; normalisation stops `LEA-1234` and `lea 1234` from failing to join. |
| E3 | **Never call the framework's `PASTA::encrypt`**: it hard-codes `nonce = 123456789`. We call `Pasta::keystream(nonce, block)` with `nonce = camera_bit<<62 ‖ slot`. | A fixed nonce reuses the keystream, so the difference of two ciphertexts leaks the difference of the timestamps. The SEAL transcipher (`pasta_3_seal.cpp:26`) hard-codes the same nonce, so **the server must be patched to take the batch nonce**. |
| E4 | Camera B adds a second tag (`tag_prev`) under the previous epoch's key when `t_B − W` falls in that epoch. | Otherwise a car crossing an epoch boundary inside the section would never join. Costs 32 B for those few records only. |
| E5 | Batches are fixed B-second grid slots, uploaded at the slot end; empty slots are uploaded too; more than 128 records means more Pasta blocks. | Upload times then depend only on the clock, not on traffic. An early "block full" flush would leak timing. Supersedes the 128-record part of D11e. |
| E6 | Records are shuffled inside each batch. | Slot order would otherwise reveal arrival order within the slot. |
| E7 | Timestamps are parsed as exact decimal centiseconds; `τ` rounds half up. | Avoids float rounding (1.45 / 0.1 = 14.4999…); the server-side ground truth must use the same rule. |
| E8 | Upload format = line-based text, version 1 (`rsu/README.md`), with evidence in base64. Wire byte counts are reported from raw sizes, not file size. | The teammate's `server/join.py` can parse it with no dependencies; base64 inflation is not counted as uplink cost. |
| E9 | The RSU build compiles only the plain Pasta-3 sources plus the portable `opt64` Keccak from the pinned framework (no AVX2, no SEAL/HElib). | Builds on the Pi (aarch64) as is. |
| E10 | The photo is random bytes; its size comes from `capture_sim` (uniform 50–200 KiB, seeded). | Sealing costs the same as for a real JPEG; no image dataset needed. |
| E11 | `verify_batches` is a test harness holding every key: it checks completeness, tags, `τ`, evidence, and (with `--pair-with`) the plaintext version of the server join and `δ = τ_B − τ_A mod p`. | End-to-end correctness check before any HE code exists. |

### Constrained-RSU evaluation (`experiments/run_rsu_bench.py`, 2026-11-25)

| # | Decision | Reason |
|---|---|---|
| E12 | Evidence is captured, sealed and written **one record at a time**; only tags and Pasta words are held per batch. | Peak memory stays at about one photo whatever the traffic (measured 5.4 MB peak). |
| E13 | `encrypt_record` raises glibc's mmap threshold to 8 MiB. | With the default (128 KiB) every 130 KB photo was a fresh `mmap`, and about 2/3 of CPU time was the kernel zero-filling pages. A camera reuses frame buffers, so the benchmark should too. |
| B1 | Until we have hardware, a weaker device is emulated with cgroup v2: one core, `CPUQuota` 100–2 %, `MemoryMax` 256–4 MB with swap off. | Reproducible on any Linux/WSL2 laptop; finds throughput and memory limits. It cannot capture ARM micro-architecture or energy. |
| B2 | Plot against the **measured** slowdown (no-privacy wall time at that quota ÷ unthrottled), not the nominal 100/quota. | Measured slowdown came out about 2× the nominal (the throttled core also clocks down), so nominal labels would understate how weak the emulated core was. |
| B3 | Peak memory is read from `/proc/self/status` `VmHWM`, not `getrusage`. | `ru_maxrss` survives `exec`, so under `systemd-run` it reported the launcher's 15 MB for every run. |
| B4 | Energy is projected, not measured: `E = P_cpu × t_cpu + P_radio × bytes / rate`, with cited board and LTE figures and sliders in the report. | No energy counters inside WSL2. The privacy *overhead* depends mainly on measured CPU time and bytes, not on the constants. |
| B5 | Baselines on the device: no privacy (plaintext) and BFV encryption of the batch (N = 4096/8192/16384). Rass 2014 to follow. | §8.1 configurations 1 and 3. BFV on the device turned out cheap on CPU but adds a fixed 0.13–2.1 MB ciphertext per batch (and per empty batch). |

## Week 3 (2026-11-28)

### Server, decryption authority, police (`server/`, `authority/`, `police/`)

| # | Decision | Reason |
|---|---|---|
| S1 | Transciphering is **our own port** of the framework's Pasta-3 SEAL circuit (`server/cpp/transcipher.cpp`, MIT, attributed) taking `(nonce, counter)` as parameters; BSGS matmul only. | Upstream `PASTA_SEAL` hard-codes the nonce (E3), generates and holds the BFV secret key itself, and prints per round. A port keeps the framework checkout unpatched beyond D9; `test_he` checks it against plain Pasta-3. |
| S2 | Keys are split by role into separate directories: DA keeps `bfv.sk`; S gets `bfv.pk`, relinearisation and Galois keys and `pasta_key.bfv`; provisioning makes `pasta_key.bfv` from DA's public key. | Matches the threat model: S never holds a secret key, DA never sees anything but results. |
| S3 | Galois keys: the Pasta-3 steps (0, −1, 128, −16k) plus ±2^k up to 128: 21 keys, 164 MiB (SEAL seeded + zstd). | SEAL composes any row rotation |s| < 128 from powers of two (NAF), which pair alignment needs; one key per shift would be 255 keys. |
| S4 | Join: each B record takes the **latest unused A record** with the same tag (or its `tag_prev`) uploaded no later than it and at most W = 30 min before it; each A record joins once. | Handles a car passing twice in one epoch and stale unmatched A records; W bounds δ (D11c). |
| S5 | S decides pairs whose slot bounds settle the outcome (`δ_max < θ` violation, `δ_min ≥ θ` compliant) without HE, using the RSU's exact rounding rule. | Reveals nothing beyond the batch timing S already sees (D11e). At B = 60 s and ΔT = 150 s only ~2 % of pairs are settled this way. |
| S6 | Threshold: violation iff `δ < θ` with **`θ = ⌈ΔT/q⌉ − 1`**, `ΔT = L / (limit + tolerance)`; tolerance is a parameter (default 0). Resolves "Threshold rounding" in timestamp_encoding.md. | Each τ is within 0.5 unit of t/q, so δ < θ guarantees the true travel time was below ΔT: rounding never counts against the driver. Trace margin (T6, ≥ 12 units) keeps ground truth exact. |
| S7 | **One speed limit** in week 3; per-class limits move to the week-6 flexibility demo. `run_e2e` uses traces without trucks. | S cannot see the vehicle class (it is inside the sealed evidence). Option A takes θ per slot, so per-class limits only need the class as a clear or encrypted field; that is a format change worth doing once, with Option B. |
| S8 | Option A masks: `r` uniform in [1, r_max], `e` uniform in [0, r), fresh per pair (libsodium); `r_max = ⌊((p−1)/2) / (2·span)⌋` = 27 at B = 60 s, one global value. | Smallest bound that keeps every uncertain pair's `m` inside (−p/2, p/2] (unit-tested exhaustively over random times); a per-pair r_max would make r's distribution depend on the slot gap. |
| S9 | One result ciphertext **per A block**: B words are masked to their slot, rotated under their A partner (grouped by B block and shift) and everything else is zeroed. | No permutation network needed; DA sees only `m` values in shuffled A slots (E6) and zeros. |
| S10 | Modulus-switch each transciphered block to **3 primes** before Option A and each result to **1 prime** before sending to DA. | Noise budget stays 96 bits at 3 primes and ends at 23 bits; Option A went from 14.2 s to 1.1 s on the 5-min run; results are ~220 KB each instead of ~2 MB. |
| S11 | S forwards evidence for flagged pairs only and deletes the rest; the **police re-check** plate equality and speed from the clear evidence and mark any false flag as *rejected*. | Gives the police an independent check on S and DA, using data they are entitled to anyway. |
| S12 | `police/open_evidence.py` calls libsodium through `ctypes`; S's join and release are stdlib Python. | No pip dependencies (R4); the same libsodium as the RSU. |
| S13 | **Not done: circuit privacy.** Result ciphertexts are not noise-flooded, so DA receives some information through the noise. | Flooding needs a larger modulus; DA already learns `m` under Option A. Revisit with Option B, where DA should learn 1 bit. |
| S14 | One top-level `CMakeLists.txt` builds RSU + server + DA; `rsu/cpp` still builds alone (no SEAL) for the Pi. Server work is spread over all cores with a thread pool. | One build for the laptop pipeline without making the Pi need SEAL. |

### End-to-end results (`experiments/run_e2e.py`)

| # | Result | Note |
|---|---|---|
| X1 | 5-min, 2-lane trace (seed 7): 289 pairs, 281 under HE; police confirmed **31 / 31** ground-truth violators, 0 rejected. | Correctness: no false positives or negatives. |
| X2 | 15-min rush hour, 3 lanes × 2,000 veh/h (seed 11): 1,442 pairs, 1,410 under HE, **76 / 76** confirmed, 0 rejected; server 64 s on 12 threads. | [results/e2e_laptop_rush.json](../results/e2e_laptop_rush.json). One section keeps up ~14× faster than real time; throughput study in week 5. |
| X3 | Evidence is still uploaded for every car. | RSU finding 3 (upload only on request) is still open; decide before week 4 hardware numbers. |
