# Timestamp encoding and plaintext modulus (D11)

Decided 2026-11-24. This resolves D11 in [design_decisions.md](design_decisions.md).
The decision log has the one-line entries (D11a–D11g); this page explains why.

## The problem

The server only ever needs the travel time `d = t_B − t_A`, compared against
the threshold `ΔT = L / v_limit`. Every value has to fit in one BFV plaintext
slot mod `p` and must not wrap in a way that flips the result. The cheapest
setting we measured (Pasta-3, N = 16384, p = 65537) holds only 17 bits.

## Decision

1. **Resolution q = 0.1 s.** At the threshold (5 km, 120 km/h, ΔT = 150 s),
   one unit is about 0.08 km/h, and 1 km/h is about 1.24 s (12 units). Legal
   tolerances are several km/h, so 0.01 s adds range and no useful precision.
   The trace generator keeps 0.01 s as ground truth, and the RSU quantises.
2. **One word per timestamp: `τ = round(t / q) mod p`, on a free-running
   clock.** There is no epoch reset and no splitting across words. The server
   computes `δ = τ_B − τ_A mod p`. This equals the true gap in units whenever
   `0 ≤ d < p·q`, which is **6553 s (109 min)** at p = 65537. The absolute clock
   value never matters, so the "overflows after 11 min" problem disappears.
3. **The server enforces the window from upload timing.** S drops any pair
   whose observed upload gap exceeds W = 30 min as compliant, without HE. A car
   that slow is far below any limit, and S already sees upload times (next
   section). Keep `W + 2B < p·q`.
4. **p = 65537 at N = 16384 for weeks 2–3** (Pasta-3, about 6–7 s per
   128-word block, 96 bits of noise budget left). That is enough for Option A
   (one plaintext multiplication and some additions) but not for Option B.
5. **The RSU treats p as a build parameter.** The choice between 65537 and a
   33-bit p at N = 32768 is made when Option B is attempted (week 6, see below).
   The RSU code and the upload format must not hard-code 17-bit words.

## The 33-bit option, measured

On 2026-11-24 we reran the IAIK `pasta_3_seal_test` KAT 1
(p = 8088322049) with N lowered from 32768 to 16384:

| N | p | Noise budget after rounds 1 / 2 / 3 | Result |
|---|---|---|---|
| 16384 | 65537 | 282 / 206 / 122, 96 after final add | ok, 7.1 s |
| 16384 | 8088322049 | 215 / 88 / **0** | **KAT fails** |
| 32768 | 8088322049 | (week-1 run) 338 left | ok, 29.5 s |

So a 33-bit p **forces N = 32768**, which costs about 4.8× more server time
per block. It does not change the RSU much: Pasta over a 33-bit field is still
cheap, and words grow from 17 to 33 bits, which is negligible next to a
50–200 KB evidence JPEG.

## Upload timing leaks coarse travel time to S

S sees when each record arrives. If an RSU uploads each record immediately,
S learns `t_A` and `t_B` to within network jitter, and so learns the travel
time. That breaks "S learns no travel times" whatever the encryption does.
Therefore:

- **RSUs upload in batches** at the end of each fixed B-second grid slot, and
  upload empty slots too. A slot with more than 128 records simply uses more
  Pasta blocks. There is no early flush when a block fills, because a flush
  would leak timing (E5). S then learns each time only up to its slot.
- B is a tunable leakage parameter, now recorded in the threat model. Default
  is **B = 60 s (provisional)**.
- Pairs whose batch gap makes the outcome certain (definitely too slow, or
  definitely too fast) are decided by S without HE. This reveals nothing beyond
  what the batch timing already gives S. Only uncertain pairs go to HE, and
  for those the gap is bounded: `|θ − δ| < 2B/q`.

## Option A masking is weak at p = 65537

Option A reveals `m = r·(θ − 1 − δ) + e` with `0 ≤ e < r`. The sign is exact
only if `|m| < p/2`. With the range limited to `|x| < 2B/q`:

| Batch B | Range 2B/q | Max r, p = 65537 | Max r, 33-bit p | Option B degree / depth |
|---|---|---|---|---|
| 10 s | 200 | 163 | 2^24.3 | 200 / 8 |
| 60 s | 1200 | **27** | 2^21.7 | 1200 / 11 |
| 128 s | 2560 | 12 | 2^20.6 | 2560 / 12 |
| 300 s | 6000 | 5 | 2^19.4 | 6000 / 13 |

Without batch-based filtering (the full 30 min window) the max r is 1, which
means no masking at all.

The trade-off fits in one line: **(S's timing uncertainty B) × (DA's masking
factor r) ≈ p·q/4**, which is about 1638 s at p = 65537 and about 6 years at
33 bits. Hiding more from S means hiding less from DA. Option A at p = 65537
is a **stepping stone** for getting the pipeline working end to end. Its
leakage to DA (approximate travel times of pseudonymous cars) must be stated
as a known weakness and never claimed as private.

## Option B is where p gets decided

Option B evaluates an exact indicator polynomial over the bounded range. Its
degree is about 2B/q, and it runs with Paterson–Stockmeyer. DA learns 1 bit
regardless of p, so the masking argument for a 33-bit p no longer applies.
Both candidates need N = 32768 for the depth:

- p = 65537, N = 32768: about 29 s per block, **525 bits** left after
  transciphering (week-1 KAT 3). Cheaper multiplications. **Preferred.**
- p = 33-bit, N = 32768: about 29.5 s per block, 338 bits left. Fallback if
  Option A with strong masking turns out to be good enough and cheaper than
  Option B.

**[VERIFY]** that a depth-11 polynomial (B = 60 s) fits in 525 bits. This is
the first task when Option B starts.

## Threshold rounding

The quantised gap `δ` can differ from `d/q` by up to one unit (0.1 s). Resolved
in week 3 (S6): violation iff `δ < θ` with `θ = ⌈ΔT/q⌉ − 1` and
`ΔT = L / (limit + tolerance)`, so rounding always favours the driver (150 s →
θ = 1499). The trace generator's margin (T6: 1 km/h, which is at least 1.24 s,
or 12 units) keeps the ground truth unambiguous.

## Knock-on effects

- `rsu/capture_sim.py` and `encrypt_record`: quantise to 0.1 s, reduce mod p,
  buffer records into batches.
- `server/join.py`: record each batch's arrival time, apply the window W,
  decide certain pairs without HE, and send only uncertain pairs to HE.
- Slot alignment: within a Pasta block, A's and B's records sit in different
  orders (overtaking), so slot i of A is not slot i of B. Packing matched pairs
  needs a homomorphic permutation or a per-record layout. **Resolved in week 3
  (S9):** one result per A block; each B word is masked and rotated under its A
  partner, using power-of-two Galois keys (S3).
- The Rass baseline should run at 0.1 s as well (a 1,500-entry table instead of
  15,000) so the comparison is fair. Both resolutions can be reported.
