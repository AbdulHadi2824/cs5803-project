# Threat model

Working copy of PROJECT_REFERENCE.md §4. Update here as the design changes;
the reference file stays the original plan.

## Parties

| Party | Role | Trust |
|---|---|---|
| Roadside unit (RSU) A, B | Reads plate + time, encrypts, uploads | Follows protocol; constrained (power, memory, cellular). Physical compromise should leak nothing about past cars beyond the current window. |
| Matching server (S) | Joins records by tag, runs the encrypted violation check | Honest-but-curious. Learns neither plates nor travel times. |
| Decryption authority (DA) | Holds BFV secret key; decrypts only the result | Does not collude with S. Sees only result ciphertexts. |
| Police (P) | Holds evidence key; opens evidence for flagged cars | Receives evidence only for violations. |
| Rogue insider | Control-room operator looking up a specific car | Must fail unless that car violated. |

## Out of scope

- S–DA collusion (would reveal travel times).
- Observers physically watching the road.
- Attacks on plate recognition; fake plates.
- Clock manipulation (assume GPS + second time source).

## Inherent leakage

- S learns that some pseudonymous record at A matches one at B in the current
  epoch. Per-section, per-epoch HMAC keys stop linking across sections or days.
- Traffic volume and timing.
- **Coarse travel times via upload timing.** S sees when records arrive, so
  RSUs upload in batches of B seconds (D11e). S then learns each time only to
  within its batch, and decides pairs whose batch gap already settles the
  outcome. B trades S's knowledge against Option A masking headroom
  (B × r ≈ p·q/4); see timestamp_encoding.md.
- Option A (masked sign reveal) leaks a scaled, noised magnitude to DA:
  `m = r(θ−1−δ)+e` with r ≤ 27 at B = 60 s (S8), i.e. each uncertain pair's
  travel time to within a factor of r of its distance from the threshold. Still
  to be analysed formally before claiming anything; Option B removes it.
- **Ciphertext noise to DA (S13).** Result ciphertexts are not noise-flooded,
  so DA also gets whatever the noise reveals about the computation. Not
  addressed in the prototype.
- Which pairs are certain (S5): S forwards pairs whose upload gap alone proves a
  violation (< 120 s at B = 60 s) without HE. This tells S nothing it could not
  compute from the upload times, but it does tell S that these pseudonymous
  records violated.

## Checks that go beyond the trust assumptions

- The police recompute the speed from the clear evidence of every forwarded
  pair (S11). A false flag by S or DA shows up as a *rejected* case, so the
  police do not have to trust S and DA for correctness, only for privacy.

## Open items

- Is DA a separate machine or an HSM-like process? Prototype: separate process
  with its own key directory (S2).
- Evidence is uploaded for every car and stored by S until the decision (RSU
  finding 3); uploading only on request would shrink what S holds.
