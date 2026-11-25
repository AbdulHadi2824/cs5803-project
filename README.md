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
| `rsu/` | Device-side client (capture sim, tag + Pasta + sealed evidence); see [rsu/README.md](rsu/README.md) | **done (week 2)**: builds, unit tests + end-to-end verifier pass |
| `server/` | Tag join, Pasta → BFV transciphering, violation check | stub |
| `authority/` | Decryption authority: decrypts only the result bit | stub |
| `police/` | Opens evidence for flagged records | stub |
| `baseline_rass2014/` | Rass et al. 2014 re-implementation | stub |
| `attack/rass_dlog/` | Discrete-log experiment on Rass parameters ([VERIFY] first) | empty |
| `traffic/` | Synthetic motorway trace generator | **done (week 1)** |
| `experiments/` | RSU / server benchmarks, energy logs | RSU constrained-laptop benchmark done ([docs/rsu_constrained_eval.md](docs/rsu_constrained_eval.md)); server stub |
| `tests/` | Unit tests (stdlib `unittest`); C++ tests via `ctest` in `rsu/cpp` | trace generator, capture sim |
| `results/`, `plots/` | Outputs | empty |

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
