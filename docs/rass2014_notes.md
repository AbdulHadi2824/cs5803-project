# Rass et al. 2014 — reading notes

S. Rass, P. Schartner, P. Horster, A. Abl. *Privacy-Preserving Speed-Limit
Enforcement.* JTLE 2(1):26–33, 2014. doi:10.12720/jtle.2.1.26-33

Week-1 task: read the paper fully (both of us). Fill in below; keep quotes short.

## Scheme summary (in our words)

- Key generation:
- Gantry A:
- Gantry B / matching:
- Evidence release (KGC):

## Parameters as stated

| Symbol | Value in paper | Section / page | Our reading |
|---|---|---|---|
| p_G | | §II.C | [VERIFY] safe prime, q_G ≥ 224 bits? |
| q_G | | | |
| ΔT | 139 s (5 km, 130 km/h) | | |
| Time resolution | 0.01 s | | |

## Trust assumptions

## Things to check for the attack (attack/rass_dlog)

- [ ] Is p_G really ~225 bits, or is this a typo for a larger group?
- [ ] Exact encoding of `(VID || pad) XOR R || t` in the exponent.
- [ ] How R is rotated (hash chain) and how many cars share one R.

## What we need for the baseline re-implementation

- PK generation, quotient `Q = PK · PK_i^{-1}`, table lookup, IBE encrypt of K.
