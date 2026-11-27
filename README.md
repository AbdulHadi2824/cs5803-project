# roadside-he

Privacy-preserving average-speed (section control) enforcement with hybrid
homomorphic encryption (Pasta → BFV). The roadside unit encrypts timestamps with
a cheap symmetric cipher; the server transciphers them into BFV and checks the
travel time under encryption, so evidence is only ever opened for violators.

See [PROJECT_REFERENCE.md](PROJECT_REFERENCE.md) for the full design, threat
model and plan, and [docs/design_decisions.md](docs/design_decisions.md) for the
decision log.

## Layout

| Path | Role | Status |
|---|---|---|
| `rsu/` | Device-side client (capture sim, tag + Pasta + sealed evidence); see [rsu/README.md](rsu/README.md) | **done (week 2)** |
| `server/` | Tag join, Pasta → BFV transciphering, Option A violation check, evidence release; see [server/README.md](server/README.md) | **done (week 3)**, Option A only |
| `authority/` | Decryption authority: BFV keys, decrypts only the result bits; see [authority/README.md](authority/README.md) | **done (week 3)** |
| `police/` | Opens forwarded evidence and re-checks the speed | **done (week 3)** |
| `baseline_rass2014/` | Rass et al. 2014 re-implementation | stub (week 5) |
| `attack/rass_dlog/` | Discrete-log experiment on Rass parameters ([VERIFY] first) | not started (week 7) |
| `traffic/` | Synthetic motorway trace generator | **done (week 1)** |
| `experiments/` | `run_rsu_bench.py` (constrained RSU, [docs/rsu_constrained_eval.md](docs/rsu_constrained_eval.md)), `run_e2e.py` (whole pipeline vs ground truth) | server throughput benchmark: stub (week 5) |
| `tests/` | Python unit tests (stdlib `unittest`); C++ tests via `ctest` | trace generator, capture sim, server join/release, police parsing |
| `results/` | Benchmark and end-to-end outputs (JSON) and the RSU report | RSU laptop benchmark, e2e rush-hour run |
| `plots/` | Figures for the report | empty |
| `docs/` | Decision log, threat model, design notes; `docs/papers/` for reference PDFs | papers not collected yet |

## Build (WSL2 Ubuntu)

Everything with HE in it uses the pinned IAIK framework and its SEAL 3.7 build
(D1, D2, D9); see [rsu/README.md](rsu/README.md) for the RSU-only build on a Pi.

```sh
sudo apt install cmake pkg-config libsodium-dev
cmake -S . -B ~/roadside-build/all -DHHE_FRAMEWORK_DIR=$HOME/hhe-eval/hybrid-HE-framework
cmake --build ~/roadside-build/all -j
ctest --test-dir ~/roadside-build/all   # test_roadside (fast) + test_he (~25 s)
```

## Run the whole pipeline

```sh
python3 -m experiments.run_e2e --build ~/roadside-build/all --work ~/roadside-runs/e2e
```

Generates a trace, runs both cameras, the server, the decryption authority and
the police, and passes only if the police confirm exactly the ground-truth
violators. Keep `--work` outside OneDrive: the server's Galois keys are ~165 MB.
[server/README.md](server/README.md) lists the individual commands.

## Generate a traffic trace

Python 3.9+; standard library only.

```sh
python -m traffic.generate_trace --lanes 2 --flow 1800 --duration 600 \
    --section-km 5 --limit-kmh 120 --violator-fraction 0.05 --seed 1 \
    --out traffic/traces/demo.csv
python -m traffic.generate_trace --help
```

This writes `demo.csv` (one row per vehicle, ground truth) and
`demo.meta.json` (all parameters, seed, summary counts). Trace CSVs are
gitignored; regenerate them from the seed.

## Tests

```sh
python -m unittest discover -s tests -t . -v
```
