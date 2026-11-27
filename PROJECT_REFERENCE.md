# Privacy at the Roadside
### Can Energy-Constrained Average-Speed Cameras Afford Homomorphic Encryption?

**Course:** Applied Cryptography, LUMS · **Team:** Hadi + teammate (2 undergrads)
**Instructor / target lab:** Dr. Muhammad Ali Siddiqi (EE, SBASSE), CHASE Lab
**Status (2026-11-28):** Proposal sent; weeks 1–3 implemented (RSU client, laptop RSU benchmark, server + DA + police with Option A, end-to-end correct against ground truth). Progress is tracked in [README.md](README.md) and [docs/design_decisions.md](docs/design_decisions.md). This file is the original plan and stays the working reference for scope.

> Items marked **[VERIFY]** are things we believe but have not confirmed. Check before relying on them in code or writing.

---

## 1. One-paragraph summary

Average-speed ("section control") cameras compute a car's speed from the time it takes between two cameras a few km apart. To do this, today's systems must link *every* car's plate and timestamps across both cameras, building a movement log of all drivers. We build a prototype in which a central server checks "was travel time below the limit?" **on encrypted data**, so only violators' evidence is ever decrypted (for the police), and nothing about compliant drivers is ever learned. The roadside unit is treated as an **energy-, memory- and bandwidth-constrained embedded device**, so the central research question is whether it can afford the cryptography. We use **hybrid homomorphic encryption** (lightweight HE-friendly cipher on the device, converted to HE on the server), measure real cost on a Raspberry Pi-class unit, and compare against the only published scheme (Rass et al., 2014) and a no-privacy baseline.

---

## 2. Why this project (alignment)

| Goal | How the project serves it |
|---|---|
| Applied Cryptography course | HE (BFV/CKKS), hybrid HE / transciphering, PRFs, hybrid PKE, threshold-style trust split, attack analysis of a published scheme |
| Get into Dr. Siddiqi's lab | His core theme is security on constrained embedded devices, measured on real hardware ("*Adding security to implantable medical devices: Can we afford it?*", EWSN 2021; IMDfence, IEEE Access 2020, reporting overhead as % of energy budget). We follow the same template for roadside units. FPGA acceleration is a natural extension that matches his background. |
| Publishable | Combination of (a) first implementation + measurement, (b) more flexible violation logic, (c) possible attack on prior scheme. |
| Feasible for 2 undergrads | No new cryptography. Existing libraries. Plate recognition taken as given (dataset). Hardware = Raspberry Pi + USB power meter. |

### Target venues
- **Embedded / his venues:** ACM Computing Frontiers (CF), Euromicro DSD, EWSN, IEEE ICC / IoT workshops; **IEEE Access** (journal). **DATE** is the stretch (most competitive).
- **Crypto / privacy side:** WAHC (HE workshop @ ACM CCS), WPES (@ CCS), VehicleSec (@ NDSS).
- Check CORE rankings before quoting any rank to Sir.

---

## 3. Problem statement

- Section control is deployed in the UK, Austria, Netherlands, Germany, and growing in Pakistan (Punjab Safe City camera-based e-challans, ANPR).
- To compute speed = distance / (t_B − t_A), the system must match each car at camera B with its record at camera A. Naively, this is a full log of plates + times for everyone.
- European law (Austria/Germany, as summarised by Rass et al.) requires: data used *only* to detect a violation; non-violators' data destroyed without trace; no plate extractable while the car is between cameras; no linking a car across multiple sections (no travel profiles).
- Pakistan has no comprehensive data-protection law, and Safe City footage/data has leaked (LHC ordered PSCA to probe leaked camera footage).

**Goal:** police get full, court-usable evidence **only for violators**; no party learns anything about compliant drivers beyond what is inherent to the road.

---

## 4. Threat model

### Parties
| Party | Role | Trust |
|---|---|---|
| **Roadside unit (RSU)** A and B | Reads plate + time, encrypts, uploads | Trusted to follow protocol; **constrained** (power, memory, cellular uplink). Physical compromise considered: should leak nothing about past cars beyond its current window. |
| **Matching server (S)** | Pairs records, runs the encrypted violation check | **Honest-but-curious.** Must learn neither plates nor travel times. |
| **Decryption authority (DA)** | Holds HE secret key, decrypts only the yes/no result | Trusted not to collude with S. Never sees ciphertexts other than result bits. |
| **Police (P)** | Holds evidence decryption key; opens evidence for flagged cars | Trusted to receive evidence, but **only** for violations. Must not be able to open evidence for compliant cars. |
| **Rogue insider** | Operator at control room, wants to look up a specific car | Must fail unless that car actually violated. |

### Out of scope (state explicitly)
- Collusion between S and DA (would reveal travel times).
- Someone physically watching the road (they can see cars anyway).
- Attacks on the plate-recognition model itself; fake plates.
- Clock manipulation (assume GPS + second time source, as in Rass et al.).

### Inherent leakage (admit honestly)
- S learns that *some* pseudonymous record at A matches *some* record at B in the current epoch (the car drove the section). Mitigated by per-section, per-epoch linking keys so records cannot be linked across sections or days.
- Volume / timing of traffic.

---

## 5. Prior work

### 5.1 Closest: Rass, Schartner, Horster, Abl (2014)
*"Privacy-Preserving Speed-Limit Enforcement,"* Journal of Traffic and Logistics Engineering 2(1):26–33, doi:10.12720/jtle.2.1.26-33. Co-author from **Kapsch TrafficCom** (academic version of the Kapsch patent EP2648170 / US8964984).

**How it works**
- Public key per car-passage: `PK = g^(((VID || pad) XOR R) || t) mod p_G`, R = randomizer shared only by two adjacent gantries, rotated via hash chain.
- Evidence encrypted with random AES key K; K encrypted with Boneh–Franklin IBE under PK.
- At gantry B, G1 computes `Q = PK · PK_i^{-1}` for every stored PK_i and looks Q up in a hashtable of `g^0 … g^ΔT`. Hit ⇔ same VID and time gap ≤ ΔT. (ΔT = 139 s for 5 km at 130 km/h → ~13,900 entries at 0.01 s resolution.)
- Operator asks the key-generation center (KGC) for IBE decryption keys only for flagged records.

**Its limitations = our gaps**
1. **No implementation, no measurements.** Pure design paper. Real cost on a roadside unit unknown.
2. **Explicitly dismisses FHE** as impractical (2014). Modern BFV/CKKS + hybrid HE changes that.
3. **Rigid violation check:** a precomputed table per (distance, limit, resolution). No per-vehicle-class limits, time-of-day/weather limits, or multi-segment checks without new tables.
4. **Weak trust model:** assumes only passive insiders ("we do not consider actively cheating insiders"); randomizer R must live in tamper-proof hardware; the KGC can decrypt everything if compromised.
5. **[VERIFY] Possible parameter flaw.** Paper states `p_G = 2·q_G + 1` (safe prime) with `q_G ≥ 224` bits. Read literally, p_G ≈ 225 bits, so discrete logs in Z_p* are feasible with the number field sieve (e.g. CADO-NFS). Recovering an exponent gives `(VID||pad) XOR R` and the timestamp t. Since R is shared by all cars in an epoch, one known plate (attacker's own car) reveals R, and then every other plate in that epoch.
   - **Do not claim this until reproduced.** Plan: re-read §II.C carefully, generate a ~225-bit safe prime, run CADO-NFS discrete log, time it. Even if they intended a larger p, the shared-R XOR structure deserves analysis.
   - Not mentioned in the proposal email on purpose.

### 5.2 Other related work
- **Patents** (Fally et al. DE102005036562; Birchbauer et al. DE102007059346): hash plates without salt, compare clear-text timestamps. Rass et al. note plates have only ~33 bits of entropy, so unsalted hashes are brute-forceable.
- **Vehicle-cooperative schemes:** Alcaide et al., IET ITS 2015 (pseudonymous vehicle identity, VANET); VPriv (Popa et al., 2009) for tolling/speed with in-car client; Blumberg et al. 2005. All need software/hardware in the car. We are **camera-only**.
- **Aggregate traffic stats:** Bentafat, Rathore, Bakiras (HBKU) point-to-point traffic-flow estimation with HE + Bloom filters (Globecom 2020); PPTM (Paillier, 2019). Aggregate counts, not individual violations.
- **Private license-plate matching:** Paillier-based protocols (Sunil/Erkin/Veugen, EUSIPCO 2016; Vaishnav & Mathuria, SPACE 2017, ANTS 2018); Bakiras group (ACNS 2020, Computer Communications 2021): encrypted watchlist at camera; Fraunhofer CKKS parking lot (IEEE ISC2 2025).
- **Formal model:** "Privacy by typing in the π-calculus" (arXiv 1710.06494) models a speed-camera privacy policy.

### 5.3 Hybrid HE / transciphering (our device-side tool)
- Idea (Naehrig et al., 2011): client encrypts with a cheap symmetric cipher; server homomorphically evaluates the cipher's decryption to obtain HE ciphertexts. Avoids sending MB-sized HE ciphertexts from a constrained device.
- **Pasta** (Dobraunig et al., TCHES 2023, issue 3): integer HHE cipher for BFV/BGV. **Pastav2** (ePrint 2024/791) up to 2× faster in plain.
- **HERA, Rubato** (CKKS-targeting). Rubato EUROCRYPT 2022.
- **Breaks to cite:** Elisabeth broken; some HERA versions broken; Rubato over integer rings broken (per Pastav2 paper). **Use Pasta / Pastav2.**
- SoK on transciphering: ePrint 2025/093. Go implementations of PASTA/HERA/Rubato on Lattigo: ePrint 2025/071 (GitHub link in paper).
- Hardware: PASTA on RISQrypt (ePrint 2026/1485); Presto accelerator for HERA/Rubato (arXiv 2507.00367); dual-mode HHE accelerator (arXiv 2512.18589). Useful for the FPGA extension discussion.

---

## 6. System design (v1)

```
          Camera A (RSU)                         Camera B (RSU)
   plate p, time t_A, photo                 plate p, time t_B, photo
          |                                         |
  tag  = HMAC(k_sec,epoch, p)               tag  = HMAC(k_sec,epoch, p)
  c_t  = PASTA_K(t_A)                       c_t  = PASTA_K(t_B)
  ev   = HybridEnc(pk_police, photo||p||t)  ev   = HybridEnc(pk_police, ...)
          |                                         |
          +--------------->  Server S  <------------+
                 1. join records by tag (same epoch)
                 2. transcipher c_t -> BFV ciphertexts [t_A], [t_B]
                 3. compute [d] = [t_B] - [t_A] - ΔT_class
                 4. compute encrypted "violation" result from [d]
                 5. send result ciphertext to DA
                          |
                 Decryption Authority (holds BFV sk)
                    decrypts result only -> violation? yes/no
                          |
           yes: S forwards ev_A, ev_B to Police -> decrypt evidence
           no : S deletes both records
```

### 6.1 Components
- **Linking tag:** `tag = HMAC-SHA256(k_{section,epoch}, normalized_plate)`. Key shared by A and B only (per section), rotated each epoch (e.g., daily, with overlap window > ΔT, same trick as Rass's randomizer switching). Prevents brute force (unlike unsalted hashes) as long as k stays on the RSU. Prevents cross-section linking.
- **Timestamp encryption:** Pasta/Pastav2 under symmetric key K; server holds `BFV.Enc(K)` (HHE key material) to transcipher.
- **Evidence encryption:** standard hybrid PKE (e.g., X25519 + AES-GCM / libsodium sealed box) under the police public key. Optional: split police key with an oversight body (2-of-2) as extension.
- **Violation logic:** see 6.2.
- **Retention:** RSU deletes plaintext immediately after encryption; S deletes unmatched/compliant records after window.

### 6.2 The encrypted comparison: options (decide early)
Need: reveal only `violation = (t_B − t_A < ΔT_class)`.

| Option | How | Pros | Cons |
|---|---|---|---|
| **A. Masked sign reveal** (start here) | S computes `[m] = r·([ΔT] − [d']) + e`, with random r > 0 large and small noise e, 0 ≤ e < r; DA decrypts m and outputs only sign | Cheap: 1 multiplication-by-plaintext; easy to implement | Leaks a scaled/noised magnitude to DA (statistical leakage, must be analysed and stated) |
| **B. Exact comparison in BFV** | Evaluate an indicator polynomial over the bounded range of d (time gaps quantized, e.g., 0.1 s, range ≤ few thousand) | DA learns exactly 1 bit | High multiplicative depth; slow; parameter tuning needed |
| **C. CKKS sign approximation** | Transcipher to CKKS (HERA/Rubato family) or switch schemes; composite polynomial sign approx | Standard technique in literature | Approximate; extra complexity; HERA/Rubato breaks to consider |
| **D. Bucketed lookup** | Like Rass's table but under HE | Mirrors baseline | Loses the flexibility argument |

Plan: implement **A** first (end-to-end working quickly), then **B** as the "exact" variant and compare cost. Flexibility (per-class limits, time-of-day) comes from ΔT being an encrypted or plaintext input chosen per record, not a fixed table.

### 6.3 Why not match plates homomorphically too?
Encrypted equality over every pair (all cars at A × all cars at B) is O(n²) HE ops per window: far too heavy. The keyed tag gives an O(n) join with leakage limited to "pseudonymous pair exists". Mention as a design trade-off; homomorphic matching is future work.

---

## 7. Implementation plan

### 7.1 Stack (proposed)
| Layer | Choice | Notes |
|---|---|---|
| HE scheme | BFV via **OpenFHE** (C++) or **Lattigo** (Go) | Pick based on which Pasta implementation we use |
| HHE cipher | **Pasta / Pastav2** | Reference: IAIK `hybrid-HE-framework` on GitHub **[VERIFY repo name/licence]**; or Go impl from ePrint 2025/071 (Lattigo) |
| Evidence crypto | libsodium (sealed boxes) / PyNaCl | |
| Tags | HMAC-SHA256 | stdlib |
| Orchestration / sim | Python | Traffic generator, experiment runner, plotting |
| RSU hardware | Raspberry Pi 4/5 (stretch: Cortex-M class for Pasta-only client) | USB power meter (e.g., UM25C/UM34C) or INA219 sensor for energy |
| Server | Laptop / lab machine; report cores and RAM | |
| Baseline | Re-implement Rass 2014 (IBE: e.g., `charm-crypto` or MIRACL / RELIC pairings) | Only needs PK generation, quotient, table lookup, IBE encrypt |

**Decision to make in week 1:** OpenFHE + C++ Pasta vs Lattigo + Go. Criterion: which has a working, documented Pasta→BFV transciphering example we can run in a day.

### 7.2 Repo structure (suggested)
```
roadside-he/
  README.md
  PROJECT_REFERENCE.md         <- this file
  docs/
    threat_model.md
    design_decisions.md        <- log every choice + reason
    rass2014_notes.md
  rsu/                         <- device-side client
    capture_sim.py             <- emits (plate, t, photo_bytes) from dataset/trace
    encrypt_record.(cpp|go)    <- tag + Pasta(t) + sealed evidence
  server/
    join.py                    <- tag join, windowing
    transcipher.(cpp|go)       <- Pasta -> BFV
    violation.(cpp|go)         <- option A / B
  authority/
    decrypt_result.(cpp|go)
  police/
    open_evidence.py
  baseline_rass2014/
    rass.py
  attack/
    rass_dlog/                 <- CADO-NFS experiment [VERIFY first]
  traffic/
    generate_trace.py          <- synthetic motorway traffic
  experiments/
    run_rsu_bench.py
    run_server_bench.py
    energy/                    <- power meter logs
  results/
  plots/
```

### 7.3 Data
- **Plates:** we do *not* build ANPR. Use synthetic Pakistani-format plate strings (e.g. `LEA-1234`, `ICT-AB-123`). Optionally a public plate image dataset only to show a realistic evidence payload size.
- **Evidence payload:** JPEG crops, ~50–200 KB, to make bandwidth numbers realistic.
- **Traffic traces:** synthetic Poisson arrivals per lane; speed distribution (e.g., normal around limit, ~5% violators); parameters: section length 5–10 km, limit 100/120 km/h (M-2 motorway style), 1–3 lanes, peak flow ~1,800–2,000 veh/h/lane **[VERIFY realistic numbers and cite a traffic-engineering source]**.

---

## 8. Experiments and metrics

### 8.1 RSU (device) side, per vehicle
- Time (ms), energy (mJ), peak RAM (KB), bytes uploaded.
- Configurations: (1) no privacy (plaintext upload), (2) Rass 2014 (PK gen + IBE encrypt), (3) pure BFV encryption of t, (4) **hybrid HE (Pasta)**.
- Report as **% of a realistic roadside power budget** (e.g., solar-powered unit, X W average) and as **max sustainable vehicles/second** on the device. This is the Siddiqi-style headline.

### 8.2 Server side
- Per-record transciphering time, violation check time, memory.
- Throughput vs traffic load: can S keep up with peak flow for N sections? Effect of batching (SIMD packing many timestamps per ciphertext).
- Option A vs Option B cost.

### 8.3 End to end
- Latency from car passing B to violation decision.
- Correctness: false positives/negatives vs plaintext ground truth (should be 0 for exact option; analyse Option A noise).

### 8.4 Security evaluation
- Table: what each party learns under each design (ours vs Rass 2014 vs plaintext). Model on Rass et al.'s Table II "data ownership".
- Leakage analysis of Option A masking.
- Rass 2014 parameter attack experiment (if confirmed).

### 8.5 Flexibility demo
- Per-vehicle-class limits (car vs truck), time-of-day limit, two consecutive sections, without changing device code or precomputing tables.

---

## 9. Milestones (adjust to course calendar)

| Week | Deliverable | Owner |
|---|---|---|
| 1 | Pick stack; run a Pasta→BFV transcipher example end to end; read Rass 2014 fully | Both |
| 2 | Traffic trace generator; RSU encrypt_record on laptop; server join | Teammate: server · Hadi: RSU |
| 3 | Violation check Option A end to end; DA + police flow; correctness tests | Both |
| 4 | Port RSU client to Raspberry Pi; power meter setup; first device numbers | Hadi |
| 5 | Rass 2014 baseline implementation; server throughput experiments | Teammate |
| 6 | Option B (exact comparison); flexibility demo | Both |
| 7 | Rass parameter attack experiment (if confirmed) | Either |
| 8 | Full experiments, plots, security table | Both |
| 9 | Report / paper draft (target venue format, e.g. IEEE 2-column) | Both |

Keep coursework deadlines first; these blocks should stay movable.

---

## 10. Open questions / decisions log

- [x] OpenFHE vs Lattigo → neither: IAIK framework + SEAL BFV (D1–D3).
- [ ] Option A leakage: acceptable for course + workshop paper? Ask Sir. (Now quantified: r ≤ 27 at B = 60 s, D11f / S8.)
- [x] Is the DA a separate machine or an HSM-like process? → separate process with its own key directory in the prototype (S2).
- [x] Time resolution and range bound for Option B → 0.1 s; |δ − θ| < 2B/q from batch timing (D11a–D11e). Depth fit still [VERIFY] (D11g).
- [ ] Rass 2014 p_G size: literal reading or typo? **[VERIFY]**
- [ ] Realistic roadside power budget figure to normalise energy numbers (find a source for solar ANPR/speed camera power draw).
- [ ] Does Punjab Safe City / NHMP actually operate section control, or only spot cameras + ANPR e-challans? **[VERIFY]**; frame as "Pakistan is building the ANPR infrastructure section control relies on".
- [ ] Cortex-M stretch: can Pasta encryption alone (no HE on device) run on an MCU? Strong embedded result if yes.

---

## 11. Talking points for Sir / lab pitch

1. Same research question as his IMD work: *can a constrained device afford privacy?*, now for roadside units.
2. The only published scheme (2014) was never implemented and explicitly ruled out HE; we revisit that with modern hybrid HE.
3. Real hardware measurements (energy per vehicle, % of power budget), not just simulation.
4. Natural hardware extension: accelerate Pasta on FPGA / embedded crypto core (prior accelerator work exists for HERA/Rubato/Pasta; cite).
5. Security contribution: stronger trust model than prior work; possible concrete attack on the prior scheme's parameters (only once verified).

---

## 12. Proposal email (as sent)

**Subject:** Project-topic finalization for Applied Cryptography

**Problem:** Average-speed cameras ("section control") are spreading worldwide, from the UK, Austria and the Netherlands to Punjab Safe City's camera-based e-challans. Two cameras a few kilometres apart read every passing number plate, and a car is fined if it covered the distance too quickly. To compute this, the system must link every car's plate and timestamps across both cameras. This builds a movement log of all drivers, most of whom broke no law, and Safe City data in Pakistan has leaked before. Our goal is that the police receive full evidence only for violators, and nobody learns anything about anyone else. Threat model: the central server that does the matching (a vendor or city data centre) is honest-but-curious and must learn neither plates nor travel times. A rogue insider must not be able to look up innocent drivers. The police are trusted to receive evidence, but only for real violations. A separate key holder decrypts only a yes/no "violation" result and does not collude with the server. The roadside unit is trusted but constrained, running on limited power and a cellular uplink.

**State of the art:** The closest work is Rass et al. (2014), developed with the traffic-enforcement company Kapsch. It hides plates and timestamps inside identity-based encryption keys, and a camera detects a violation by matching each new car against stored cars using a precomputed table of all violating time gaps. Only violators' evidence can be decrypted, through a trusted key server. The paper explicitly rules out homomorphic encryption as impractical at the time. Other approaches either compare timestamps in the clear (earlier patents) or require cryptographic hardware inside the vehicle. Meanwhile, modern HE libraries (CKKS/BFV) and hybrid HE (a lightweight device-side cipher such as PASTA, converted to HE on the server) have made computation on encrypted data practical, but they have not been applied to traffic enforcement.

**Gaps:** (1) The existing scheme was never implemented or measured, so the real cost of privacy on a roadside unit is unknown. (2) Its violation check is a fixed lookup table that cannot easily support different limits for vehicle classes, time-of-day limits or multi-segment checks. (3) Its security assumes only passive insiders and relies on tamper-proof hardware, and we will also check its parameter choices. We will build an HE-based section-control prototype in which only violators' evidence is ever decrypted, and measure energy, latency, memory and bandwidth per vehicle on an embedded roadside unit (Raspberry Pi-class, with power measurement). We will compare it against a re-implementation of the 2014 scheme and against no privacy, and test whether the server can keep up with peak motorway traffic. Accelerating the device-side cipher in hardware, such as on an FPGA, is a natural extension.

---

## 13. Kick-off prompt for Claude Code (or any coding agent)

```
Read PROJECT_REFERENCE.md fully. We are building a privacy-preserving
average-speed (section control) prototype using hybrid homomorphic
encryption (Pasta -> BFV). Week 1 goal only:
1. Find and evaluate available Pasta/Pastav2 implementations that support
   transciphering into BFV (OpenFHE/SEAL C++ or Lattigo Go). Report
   licence, build steps, and whether an end-to-end example runs.
2. Set up the repo skeleton from section 7.2.
3. Write traffic/generate_trace.py (Poisson arrivals, configurable lanes,
   section length, speed limit, violator fraction) with a CLI.
Do not implement the violation logic yet. Log every decision in
docs/design_decisions.md with a one-line reason.
```

---

## 14. References (to collect PDFs into `docs/papers/`)

1. S. Rass, P. Schartner, P. Horster, A. Abl. *Privacy-Preserving Speed-Limit Enforcement.* J. Traffic and Logistics Engineering 2(1), 2014. doi:10.12720/jtle.2.1.26-33
2. Kapsch patent: *Method for detecting a speed violation of a vehicle*, EP2648170 / US8964984.
3. C. Dobraunig et al. *Pasta: A Case for Hybrid Homomorphic Encryption.* IACR TCHES 2023(3):30–73.
4. Pastav2: IACR ePrint 2024/791.
5. J. Ha et al. *Rubato: Noisy Ciphers for Approximate Homomorphic Encryption.* EUROCRYPT 2022.
6. SoK transciphering: IACR ePrint 2025/093. HHE implementations in Go/Lattigo: IACR ePrint 2025/071.
7. A. Alcaide et al. *Privacy-aware average speed monitoring system for VANETs.* IET ITS 9(3), 2015.
8. R. A. Popa, H. Balakrishnan, A. Blumberg. *VPriv: Protecting Privacy in Location-Based Vehicular Services.* USENIX Security 2009.
9. E. Bentafat, M. M. Rathore, S. Bakiras. *Privacy-Preserving Traffic Flow Estimation for Road Networks.* IEEE Globecom 2020. Also *A Practical System for Privacy-Preserving Video Surveillance*, ACNS 2020.
10. K. Barlage et al. *Privacy-Preserving Parking Lot Surveillance Utilizing Homomorphic Encryption.* IEEE ISC2 2025.
11. M. A. Siddiqi et al. *Adding Security to Implantable Medical Devices: Can We Afford It?* EWSN 2021. *IMDfence*, IEEE Access 2020. *IMD Security vs. Energy*, CF 2019 (poster). (Style template for our evaluation.)
12. OpenFHE (openfhe.org), Lattigo (github.com/tuneinsight/lattigo), CADO-NFS (for the attack experiment).
