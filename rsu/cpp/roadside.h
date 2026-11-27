// Shared RSU-side primitives: plate tags, timestamp encoding, Pasta
// encryption with explicit nonces, evidence sealing, key and batch files.
//
// Design references: docs/design_decisions.md (D11a-D11g, E1-E9) and
// docs/timestamp_encoding.md.
#pragma once

#include <array>
#include <cstdint>
#include <iosfwd>
#include <string>
#include <vector>

namespace roadside {

constexpr size_t kPastaKeyWords = 256;    // Pasta-3 key size
constexpr size_t kPastaBlockWords = 128;  // Pasta-3 block size
constexpr size_t kTagBytes = 32;          // HMAC-SHA256

using Bytes = std::vector<uint8_t>;
using Key32 = std::array<uint8_t, 32>;

void init_crypto();  // sodium_init(); throws on failure

// ---- plates, time, tags ---------------------------------------------------
std::string normalize_plate(const std::string& plate);  // upper-case, [A-Z0-9] only
int64_t parse_centiseconds(const std::string& t);        // "174.66" -> 17466 (exact)
int64_t floor_div(int64_t a, int64_t b);
// tau = round-half-up(cs / q_cs) mod p   (D11a/D11b)
uint64_t tau_from_cs(int64_t cs, int64_t q_cs, uint64_t p);
Key32 epoch_key(const Key32& section_key, int64_t epoch);
Key32 plate_tag(const Key32& epoch_key, const std::string& normalized_plate);

// ---- Pasta-3 ---------------------------------------------------------------
struct PastaKey {
  uint64_t p = 0;
  std::vector<uint64_t> words;  // kPastaKeyWords elements in [0, p)
};
// Unique per (camera, batch slot); never reuse a nonce under one key (E3).
uint64_t batch_nonce(int camera_bit, int64_t slot);
std::vector<uint64_t> pasta_encrypt(const PastaKey& k, uint64_t nonce,
                                    const std::vector<uint64_t>& m);
std::vector<uint64_t> pasta_decrypt(const PastaKey& k, uint64_t nonce,
                                    const std::vector<uint64_t>& c);
uint64_t random_field_element(uint64_t p);
unsigned bit_length(uint64_t x);

// ---- encodings ---------------------------------------------------------------
std::string to_hex(const uint8_t* data, size_t n);
Bytes from_hex(const std::string& s);
std::string to_b64(const Bytes& b);
Bytes from_b64(const std::string& s);

// ---- keys --------------------------------------------------------------------
struct Keys {
  Key32 section{};    // per-section HMAC master key (RSU A and B)
  PastaKey pasta;     // shared with the server only as BFV.Enc(K)
  Key32 police_pk{};  // X25519 public key for sealed boxes
  Key32 police_sk{};  // only loaded by police / verification tools
  bool has_sk = false;
};
void write_keys(const std::string& dir, const Keys& k);
Keys load_keys(const std::string& dir, bool need_police_sk);

// ---- evidence ----------------------------------------------------------------
struct Evidence {
  std::string plate, t, camera, vehicle_class;
  Bytes photo;
};
Bytes evidence_serialize(const Evidence& e);
Evidence evidence_parse(const Bytes& b);
Bytes seal(const Bytes& plain, const Key32& pk);
Bytes unseal(const Bytes& sealed, const Key32& pk, const Key32& sk);

// ---- per-camera capture CSV (from rsu/capture_sim.py) -----------------------
struct CaptureRecord {
  std::string vehicle_id, plate, vehicle_class, t;
  int64_t t_cs = 0;
  size_t photo_bytes = 0;
};
std::vector<CaptureRecord> read_capture_csv(const std::string& path);

// ---- batch upload file (format: rsu/README.md) ------------------------------
struct BatchRecord {
  std::string tag_hex;
  std::string tag_prev_hex;  // "-" when absent
  std::string evidence_b64;
};
struct Batch {
  std::string section, camera;
  int64_t slot = 0, batch_cs = 0, upload_cs = 0, q_cs = 0;
  uint64_t nonce = 0, p = 0;
  std::vector<uint64_t> ct;  // Pasta ciphertext words, one per record, same order
  std::vector<BatchRecord> recs;
};
void write_batch(const std::string& path, const Batch& b);
// Streaming form used by the RSU: header (n = b.ct.size()), then one line per
// record, so only one evidence item is in memory at a time.
void write_batch_header(std::ostream& f, const Batch& b);
void write_batch_record(std::ostream& f, const BatchRecord& r);
// with_records = false skips the evidence lines (only counts them), so a
// server reading many batches does not hold every photo in memory.
Batch read_batch(const std::string& path, bool with_records = true);

}  // namespace roadside
