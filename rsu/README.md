# rsu/

The roadside-unit (camera) side. Decisions: D11a–D11g and E1–E11 in
[docs/design_decisions.md](../docs/design_decisions.md).

| File | Role |
|---|---|
| `capture_sim.py` | Splits a trace into `camera_A.csv` / `camera_B.csv` (plate, t, class, photo size). |
| `cpp/encrypt_record` | The RSU client: tags, Pasta-3 timestamps, sealed evidence, batch uploads. |
| `cpp/rsu_keygen` | Provisions a section: HMAC key, Pasta key, police key pair (prototype: one dir). |
| `cpp/verify_batches` | Test harness holding all keys: checks the output and the plaintext A/B join. |
| `cpp/test_roadside` | Unit tests, including a cross-check of our Pasta against the IAIK reference. |

## Build (WSL2 Ubuntu or Raspberry Pi OS)

Needs the pinned IAIK framework checkout (D1, D9), CMake, and libsodium:

```sh
sudo apt install cmake pkg-config libsodium-dev
cmake -S rsu/cpp -B ~/roadside-build/rsu -DHHE_FRAMEWORK_DIR=$HOME/hhe-eval/hybrid-HE-framework
cmake --build ~/roadside-build/rsu -j
ctest --test-dir ~/roadside-build/rsu
```

Only plain Pasta-3 and the portable Keccak are compiled; SEAL/HElib are not
needed on the RSU. On the laptop, the top-level `CMakeLists.txt` builds this
together with the server and DA tools (see the main README); this standalone
build is for the Pi.

## Run end to end

```sh
python -m traffic.generate_trace --duration 600 --seed 1 --out traffic/traces/demo.csv
python -m rsu.capture_sim --trace traffic/traces/demo.csv --out-dir runs/demo
B=~/roadside-build/rsu
$B/rsu_keygen --out runs/demo/keys
$B/encrypt_record --camera A --in runs/demo/camera_A.csv --keys runs/demo/keys --out runs/demo/up_A
$B/encrypt_record --camera B --in runs/demo/camera_B.csv --keys runs/demo/keys --out runs/demo/up_B
$B/verify_batches --keys runs/demo/keys --camera A --batches runs/demo/up_A \
    --in runs/demo/camera_A.csv --pair-with runs/demo/up_B
```

`encrypt_record` options: `--batch-s 60` (B), `--q-s 0.1` (resolution),
`--epoch-s 86400` (tag key rotation), `--window-s 1800` (W), `--section S1`.
It prints per-vehicle time and uplink bytes, and writes per-batch numbers to
`up_X/rsu_stats.csv`. `runs/` is gitignored.

## Upload batch format (v1)

One file per grid slot, `batch_<slot>.txt`, uploaded at the slot end:

```
roadside-he-batch v1
section S1
camera A
slot 12                 # floor(t / B)
batch_cs 6000           # B in centiseconds
upload_cs 78000         # (slot + 1) * B: the only time S sees
q_cs 10                 # timestamp resolution (0.1 s)
p 65537                 # Pasta / BFV plaintext modulus
nonce 12                # camera_bit << 62 | slot; the server needs it to transcipher
n 57
ct 40213 911 ...        # n Pasta-3 ciphertext words; word i belongs to rec line i
rec <tag hex> <tag_prev hex or -> <sealed evidence, base64>
...
```

For the server:

- Join on `tag`. A B record's `tag_prev` (when not `-`) is its tag under the
  previous epoch's key; try it if `tag` has no match.
- Pasta word i is record i's encrypted `τ = round(t / q) mod p`. The block of
  word i is `i / 128`, and its keystream counter is that block index.
- The framework's SEAL transcipher hard-codes nonce `123456789`. It must be
  changed to use this file's `nonce` (E3).
- Never open `evidence`: only the police key can.
