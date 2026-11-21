# rsu/

Device-side client.

- `capture_sim.py`: emits (plate, t, photo_bytes) for one camera from a trace (stub).
- `encrypt_record.(cpp|go)`: HMAC tag + Pasta(t) + sealed evidence. Not created yet: language follows the HHE library choice (see docs/design_decisions.md).
