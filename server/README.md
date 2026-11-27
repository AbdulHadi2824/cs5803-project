# server/

The matching server S: honest-but-curious, never holds a secret key. Decisions:
S1–S14 in [docs/design_decisions.md](../docs/design_decisions.md).

| File | Role |
|---|---|
| `batchfile.py` | Reads RSU batch files (format v1, [rsu/README.md](../rsu/README.md)); no decryption. |
| `join.py` | Tag join of A and B records, window W, and the decisions batch timing already settles; writes the HE jobs. |
| `cpp/transcipher.*` | Pasta-3 → BFV with the batch's own nonce (port of the IAIK circuit; E3, S1). |
| `cpp/violation.*` | Option A: aligns each pair's B word under its A word and builds `m = r(θ−1−δ)+e`. |
| `cpp/server_violation` | The HE step: transcipher the needed blocks, run Option A, write result ciphertexts for DA. |
| `cpp/encrypt_pasta_key` | Provisioning: encrypts the section's Pasta key under DA's BFV public key → `pasta_key.bfv`. |
| `cpp/test_he` | Unit test: transcipher vs plain Pasta-3, Option A values, noise budget after modulus switching. |
| `release.py` | Combines S's certain decisions with DA's bits; forwards sealed evidence for violations, drops the rest. |

## Flow and commands

`experiments/run_e2e.py` runs all of this; by hand (B = build dir, W = work dir):

```sh
# once per section: keys
$B/rsu/cpp/rsu_keygen --out $W/keys                          # provisioning
$B/authority/cpp/da_keygen --da $W/da --server $W/server     # DA
$B/server/cpp/encrypt_pasta_key --rsu-keys $W/keys --server $W/server

# cameras upload batches to up_A/ and up_B/ (see rsu/README.md), then S:
python3 -m server.join --a-batches $W/up_A --b-batches $W/up_B \
    --section-km 5 --limit-kmh 120 --out $W/join
$B/server/cpp/server_violation --server $W/server --jobs $W/join/jobs.txt --out $W/he
$B/authority/cpp/decrypt_result --da $W/da --in $W/he --out $W/decisions.txt   # DA
python3 -m server.release --join $W/join --he $W/he --decisions $W/decisions.txt \
    --out $W/police_in
python3 -m police.open_evidence --keys $W/keys --in $W/police_in --out $W/violations.csv
```

## What S decides, and what goes to HE

S sees only the upload slot of each record (B = 60 s), so for a pair in slots
(sA, sB) the quantised travel time δ = τ_B − τ_A lies in a known interval
[δ_min, δ_max] (`join.delta_bounds`, same rounding as the RSU). With the
threshold θ (violation iff δ < θ, `θ = ⌈ΔT/q⌉ − 1`, S6):

- δ_max < θ: **certain violation**, forwarded without HE (S already knew the gap is < 120 s);
- δ_min ≥ θ: **certain compliant**, deleted without HE;
- otherwise: **HE**. At 5 km / 120 km/h / B = 60 s almost every pair lands here
  (1,410 of 1,442 in the rush-hour run).

## Files between the parties

| File | From → to | Contents |
|---|---|---|
| `join/jobs.txt` | S (Python) → S (C++) | `p`, `r_max`, referenced batch files, `pair <id> <A batch> <A idx> <B batch> <B idx> <θ>` |
| `join/pairs.tsv` | S only | every pair, its slots and decision |
| `he/result_<k>.ct` | S → DA | one BFV ciphertext per A block, at 1 prime (~220 KB) |
| `he/result_<k>.slots` | S → DA | which slots to read |
| `he/he_map.tsv` | S only | (result, slot) → pair id |
| `decisions.txt` | DA → S | `<result> <slot> <bit>`, 1 = violation |
| `police_in/evidence_<id>.txt` | S → police | `A <sealed b64>` / `B <sealed b64>` |

## Measured (laptop, i5-1335U, WSL2, 12 threads)

Rush hour, 15 min, 3 lanes × 2,000 veh/h ([results/e2e_laptop_rush.json](../results/e2e_laptop_rush.json)):
31 Pasta blocks transciphered in 57 s wall (≈ 19.6 s per block with 12 threads
sharing the CPU; ≈ 6 s single-threaded, week 1), Option A for 1,410 pairs in
5.1 s, 15 result ciphertexts (3.3 MB) to DA. The server needs ~64 s for 900 s of
traffic on one section. The proper throughput study is week 5
(`experiments/run_server_bench.py`).
