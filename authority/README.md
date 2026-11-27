# authority/

The decryption authority DA: holds the BFV secret key, does not collude with
the server, and decrypts only Option A result ciphertexts.

| Tool | Role |
|---|---|
| `cpp/da_keygen` | Makes the BFV keys. Writes `bfv.sk` to DA's directory only; the server gets `bfv.pk`, `bfv.rk`, `bfv.gk` (21 Galois steps, ~165 MB). |
| `cpp/decrypt_result` | Decrypts `result_<k>.ct`, reads the listed slots and returns one bit each (`m ≥ 0` ⇔ violation). Prints the minimum noise budget (23 bits in our runs). |

What DA learns (D11f, threat model): for each uncertain pair, the masked value
`m = r(θ−1−δ)+e` with `r ≤ 27`, i.e. the travel time of a pseudonymous pair to
within about a factor of r. This is the documented weakness of Option A;
Option B (week 6) reduces it to one bit. DA also gets the ciphertext noise,
which is not flooded (S13).

Build: top-level `CMakeLists.txt` (see the main README).
