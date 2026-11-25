# Constrained-RSU evaluation on a laptop (pre-hardware)

Goal: estimate, before we have a Raspberry Pi and a power meter, whether a
constrained roadside unit can afford our privacy scheme at city rush-hour
traffic, and what exactly the hardware is needed to confirm.

Raw numbers: [results/rsu_bench_laptop.json](../results/rsu_bench_laptop.json),
produced by [experiments/run_rsu_bench.py](../experiments/run_rsu_bench.py).

## Method

**Host.** Intel Core i5-1335U laptop, WSL2 Ubuntu 24.04, GCC 13.3, `-O2`
(CMake Release). Everything runs on **one core** (cgroup `AllowedCPUs=0`); the
RSU client is single-threaded.

**Emulating a slower core.** A cgroup v2 `CPUQuota` of q % gives the process
q % of one laptop core, so it behaves like a core 100/q times slower:
100, 50, 25, 10, 5, 2 % = 1×, 2×, 4×, 10×, 20×, 50×. This captures *how
much* slower, not *how* an ARM core differs (no crypto extensions on the Pi 4,
different cache/memory system), which is why the Pi is still needed.

**Where the real boards sit** (Geekbench 6 single-core; user-submitted runs,
so ranges, not point values):

| Device | GB6 single-core | Slowdown vs laptop core |
|---|---|---|
| Laptop (i5-1335U) | ~2,000–2,400 (i5-1235U run: 1,979) | 1× |
| Raspberry Pi 4 (Cortex-A72, 1.8 GHz) | 300–350 | **~6–8×** |
| Raspberry Pi Zero 2 W (Cortex-A53, 1 GHz) | 41–57 | **~35–60×** |

The 1335U itself had no public GB6 run in our search; we bracket it from the
1235U. **[VERIFY]** by running Geekbench on this laptop.

**Memory caps.** cgroup `MemoryMax` with swap disabled: 256, 64, 32, 16, 8 MB.
A run that exceeds the cap is OOM-killed and recorded as failed.

**Workload.** Synthetic city rush hour at one camera: 3 lanes × 2,000 veh/h for
15 min (≈ 1.6 veh/s at the camera), 10 % trucks, photos 50–200 KiB. Real-data
replay (pNEUMA/NGSIM) is deferred; the trace is an input, so it can be swapped.

**Configurations** (PROJECT_REFERENCE §8.1):

1. `plain`: no privacy. Plate, time, class and photo uploaded in the clear.
2. `hhe`: our design. HMAC tag + Pasta-3 timestamp + sealed-box evidence.
3. `bfv`: baseline. Timestamps encrypted with BFV directly on the device
   (one batched ciphertext per 60 s batch, the most favourable case), at
   N = 4096 / 8192 / 16384, p = 65537.
4. Rass et al. 2014: to come with the teammate's re-implementation.

`--write 0`: the client does all on-device work but does not write files, so
disk I/O on the laptop does not pollute the numbers. Photo generation (random
bytes standing in for the camera JPEG) is in the wall time of both `plain`
and `hhe`, so the difference is the privacy overhead.

Each CPU-sweep point is the median of 3 runs.

## Energy and uplink model (projection, not measurement)

Energy cannot be measured on the laptop (no RAPL inside WSL2). Per vehicle:

    E = P_cpu,active × t_cpu  +  P_radio × (bytes × 8 / R_uplink)

| Constant | Value used | Source |
|---|---|---|
| Pi 4 power, idle / full load | ~2.7–2.9 W / ~6.4–6.8 W | raspberry.tips 2026 comparison; RPi thermal whitepaper gives 3–4 W minimum |
| Pi Zero 2 W, idle / stress | ~0.6 W / ~1.2–3 W (280 / 580 mA measured) | Tom's Hardware review; Hackster review |
| LTE uplink power | 1.06 W base, up to 3.3 W at high uplink rate | Huang et al., MobiSys 2012 (excerpt; exact model coefficients **[VERIFY]** from the paper) |
| Uplink throughput R | 5 Mbps (sweep 2–20) | assumption **[VERIFY]** for Pakistani 4G |
| Roadside power budget | none assumed | open question in PROJECT_REFERENCE §10 |

Because `plain` and `hhe` upload the same photo, the radio terms nearly cancel
in the **overhead**; the conclusions rest on the CPU and byte differences, which
we measure, more than on these constants.

## Results (run of 2026-11-25)

Interactive report: `results/rsu_report.html` (built by
`python -m experiments.make_rsu_report`), published at
https://claude.ai/artifact/MAGdVTjeun1wX3HZZsV9wA (private until shared).

Workload: 1,491 cars at camera A in 15 min, i.e. **1.66 cars/s** of demand.

| Throttle | Measured slowdown | No privacy (cars/s) | Our design (cars/s) | Headroom vs demand |
|---|---|---|---|---|
| 100 % | 1× | 2,738 | 1,758 | 1,061× |
| 50 % | 2.9× | 929 | 640 | 386× |
| 25 % | 6.0× (≈ Pi 4) | 459 | 282 | 170× |
| 10 % | 16.7× | 164 | 101 | 61× |
| 5 % | 38.3× (≈ Pi Zero 2 W) | 72 | 44.5 | 27× |
| 2 % | 104× | 26 | 17.2 | **10×** |

Per car on one unthrottled laptop core: tag 1 µs, Pasta-3 18 µs, sealing the
~129 KB evidence 166 µs; **185 µs of privacy work in total**, +152 bytes on the
wire (32 B tag, ~2 B Pasta word, 48 B sealed-box overhead, header share).

Memory: peak RSS 5.4 MB (no privacy: 4.8 MB), flat across traffic (E12). Our
client and the no-privacy client both ran under a **4 MB** cgroup cap (shared
library pages are not charged to the program). BFV on the device needed
8 MB (N=4096), 16 MB (N=8192) and 78 MB peak (N=16384; killed at 64 MB).

BFV on the device (99 cars per 60 s batch): 10 / 27 / 85 µs per car to
encrypt for N = 4096 / 8192 / 16384, i.e. cheaper on CPU than Pasta, but each
batch carries a **0.13 / 0.53 / 2.1 MB** ciphertext (1.3–21 KB per car at rush
hour, and the full amount for every empty night-time batch: 7.9–126 MB per
hour), plus a 0.2–2.4 MB public key stored on the camera.

Projected energy (Pi 4 defaults: 7× slowdown, +1 W while encrypting, LTE
2.5 W at 5 Mbps): privacy costs about **1.9 mJ per car**, against about
**515 mJ** to upload the evidence photo, which both designs must send:
**≈ 0.4 % energy overhead**.

### Findings to carry forward

1. The camera's privacy cost is dominated by sealing the evidence photo,
   not by the HE-friendly cipher. The Pasta part is about 18 µs per car.
2. Hybrid HE's advantage on the device is **upload size and memory, not CPU**.
   Batched BFV is CPU-cheap but needs fixed-size ciphertexts and a large
   public key.
3. Uploading ~130 KB of evidence for **every** car uses about a third of a
   5 Mbps uplink at rush hour, with or without privacy. Possible design change:
   the camera keeps sealed evidence locally and uploads it only for flagged
   tags. **Open: discuss before implementing.**
4. The throttled cores ran about 2× slower than the nominal quota, so the
   emulation is pessimistic. Hardware numbers should come out better, not worse,
   on CPU; energy and ARM-specific behaviour still need the board.
