# Pasta / Pastav2 → BFV implementations: week-1 evaluation

Evaluated 2026-11-22. Machine: Windows 11 laptop, WSL2 Ubuntu 24.04, GCC 13.3,
CMake 3.28, 12 logical cores, **~7.5 GB RAM visible to WSL**.

## Candidates

| Implementation | Lang / HE lib | Pasta | Pastav2 | Licence | Last activity | E2E Pasta→BFV runs? |
|---|---|---|---|---|---|---|
| [IAIK/hybrid-HE-framework](https://github.com/IAIK/hybrid-HE-framework) (Pasta authors, TU Graz) | C++ / SEAL 3.7.3 (BFV), HElib 2.2.2 (BGV), TFHE | 3, 4 | 3, 4 (`pasta2_*`) | **MIT** (`LICENCE`) | 2024-11 (commit `dafd7e7`) | **Yes**, see results below (needs a 1-line fix on GCC 13) |
| [fedejinich/hhego](https://github.com/fedejinich/hhego) | Go / Lattigo v4 (pseudo-version) BFV | yes | no | **none in repo** (all rights reserved by default) | 2023-11 | Not tried: no Go toolchain installed, and the missing licence rules it out as a dependency |
| HHE Land, ePrint [2025/071](https://eprint.iacr.org/2025/071) (Tampere; ACM CSUR) | Go / Lattigo | yes | not stated | unknown | 2026-06 (paper rev.) | Not tried: paper says the code is on GitHub, but ePrint returned 403 to our fetch, so we have no URL yet. **TODO: download the PDF by hand and find the link.** |
| [georgeturcasubb/pasta-subgroup-packing](https://github.com/georgeturcasubb/pasta-subgroup-packing) | C++ / HElib 2.3.0 (**BGV**) | Pasta-3 | no | dependencies keep their own licences (Pasta MIT, HElib Apache-2.0); no licence declared for its own code | 2026-09 | Not tried: BGV only; useful reading for batching many records per ciphertext |
| OpenFHE port | n/a | none found | none found | n/a | n/a | No public Pasta→OpenFHE implementation found |

**Choice:** IAIK framework + SEAL BFV (see design_decisions.md D1–D2).

## Build steps (IAIK framework, WSL2 Ubuntu 24.04)

```bash
sudo apt install build-essential cmake autoconf automake libtool libgmp-dev wget
git clone https://github.com/IAIK/hybrid-HE-framework ~/hhe-eval/hybrid-HE-framework
cd ~/hhe-eval/hybrid-HE-framework
# GCC 13 fix: utils.h uses std::array without including <array>
sed -i '0,/#include/s//#include <array>\n#include/' ciphers/common/utils.h
mkdir build && cd build
cmake ..          # runs thirdparty/build.sh: submodules + NTL, HElib, SEAL, TFHE, m4ri (~20 min)
make -j6 pasta_3_seal_test pasta_4_seal_test pasta2_3_seal_test pasta2_4_seal_test \
         pasta_3_test pasta2_3_test        # ~20 s
./tests/pasta_3_seal_test
```

Gotchas found:

- `cmake ..` builds **all** HE libraries (HElib + NTL dominate the ~20 min),
  even if only SEAL is needed: the top-level CMake requires HElib.
- Without the `<array>` fix, a full `make` fails (`he_only_test`, ...) on GCC 13.
  Build only the targets you need.
- The SEAL test binaries run a fixed list of KATs, and the late ones use
  N = 65536 with a 1740-bit modulus. On 7.5 GB that test was **OOM-killed**
  (peak RSS ~7.5 GB). Tests 0–4 had already passed. Give WSL more memory
  (`.wslconfig`) or edit `testvectors.h` to drop the large tests.
- Driving WSL from Git Bash: set `MSYS_NO_PATHCONV=1` and put commands with
  `$vars` in a script file. Otherwise Git Bash expands or mangles them first.

## Results: Pasta-3 (plain KATs and SEAL BFV transciphering)

Plaintext Pasta-3 and Pastav2-3: all 9 KATs pass; one block takes a few
thousand cycles (~0–3 ms including setup).

`pasta_3_seal_test`: each test BFV-encrypts the Pasta key, homomorphically
decrypts a Pasta ciphertext block (128 words), BFV-decrypts it and compares
with the plaintext. Single-threaded.

| Test | N | plaintext modulus t | Key enc | Transcipher 1 block | Noise budget left | Result |
|---|---|---|---|---|---|---|
| 0 | 16384 | 65537 (17 bit) | 9 ms | **6.1 s** | 95 bits | ok |
| 1 | 32768 | 8088322049 (33 bit) | 43 ms | 29.5 s | 338 bits | ok |
| 2 | 32768 | 1096486890805657601 (60 bit) | 42 ms | 37.5 s | 41 bits | ok |
| 3 | 32768 | 65537, 200 elements (2 blocks) + 3-matrix use case | 40 ms | 58.8 s | 525 → 365 after use case | ok |
| 4 | 32768 | 33 bit, same use case | 41 ms | 60.1 s | 339 → 300 | ok |
| 5 | 65536 | 60 bit | n/a | n/a | n/a | **OOM-killed** |

Final ciphertext after the use case: ~7.4 MB.

## Results: Pastav2-3 (SEAL)

`pasta2_3_seal_test`, same KAT structure and parameters as above.

| Test | N | t | Transcipher 1 block | Pasta-3 for comparison | Result |
|---|---|---|---|---|---|
| 0 | 16384 | 17 bit | **6.0 s** | 6.1 s | ok |
| 1 | 32768 | 33 bit | 29.4 s | 29.5 s | ok |
| 2 | 32768 | 60 bit | 37.5 s | 37.5 s | ok |
| 3 | 32768 | 17 bit, use case | 56.7 s | 58.8 s | ok |
| 4 | 32768 | 33 bit, use case | 57.5 s | 60.1 s | ok |
| 5 | 65536 | 60 bit | n/a | n/a | **OOM-killed** |

The HE cost is the same as Pasta-3, which matches the Pastav2 paper's claim
for SEAL. Pastav2's gain is on the plaintext (RSU) side, so measure it on the Pi.

## Follow-up probe (2026-11-24): 33-bit p at N = 16384

KAT 1 (p = 8088322049) rerun with N lowered from 32768 to 16384, everything
else unchanged; the original `testvectors.h` was restored afterwards.
Noise budget after rounds 1 / 2 / 3 was 215 / 88 / **0**, and the KAT
**fails**. For comparison, p = 65537 at N = 16384 gave 282 / 206 / 122 (96 after
the final add), ok in 7.1 s. So a 33-bit p needs N = 32768. Outcome: D11a–D11g.

## What this means for the project (week-2 input)

1. **E2E works**, so the Pasta→BFV path is not a blocker. Pasta-3 with t = 65537
   is the cheapest setting: 6 s per 128-word block, single core.
2. **Plaintext range matters.** With t = 65537 a slot holds < 2^16. An absolute
   timestamp at 0.01 s resolution overflows that in ~11 minutes. Options for
   week 2: (a) a larger t (33 bit: ~5× slower); (b) timestamps relative to a
   short epoch; (c) split a timestamp over two words; (d) send timestamps reduced
mod t and rely on `t_B − t_A mod t` being exact while the true gap is < t·res
(655 s at 0.01 s, so this works only for short sections or a coarser
resolution). Decide together with the
   Option A masking range, because the masked value must not wrap mod t either.
3. **Amortisation.** One block holds 128 words, so if records can share a block
   (batching at the server or several fields per record), the per-record cost
   drops a lot. See subgroup-packing paper.
4. **RSU side is cheap.** Plain Pasta encryption is microseconds to
   milliseconds on a laptop, which is promising for the Pi / Cortex-M question.
