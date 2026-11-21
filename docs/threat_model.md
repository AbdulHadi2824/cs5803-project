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
- Option A (masked sign reveal) leaks a scaled, noised magnitude to DA; to be
  analysed before claiming anything.

## Open items

- Is DA a separate machine or an HSM-like process? Prototype: separate process.
