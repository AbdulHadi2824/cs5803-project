// Unit tests for the RSU primitives. Run: ctest (or ./test_roadside).
#include <sodium.h>

#include <iostream>
#include <string>

#include "pasta_3/plain/pasta_3_plain.h"
#include "roadside.h"

using namespace roadside;

static int failures = 0;
#define CHECK(cond)                                                       \
  do {                                                                    \
    if (!(cond)) {                                                        \
      std::cerr << __FILE__ << ":" << __LINE__ << ": CHECK(" #cond ")\n"; \
      ++failures;                                                         \
    }                                                                     \
  } while (0)

template <class F>
static bool throws(F f) {
  try { f(); } catch (const std::exception&) { return true; }
  return false;
}

static PastaKey random_key(uint64_t p) {
  PastaKey k{p, {}};
  for (size_t i = 0; i < kPastaKeyWords; ++i) k.words.push_back(random_field_element(p));
  return k;
}

int main() {
  init_crypto();

  // Timestamps: exact decimal parse, round half up, wrap mod p.
  CHECK(parse_centiseconds("174.66") == 17466);
  CHECK(parse_centiseconds("0.08") == 8);
  CHECK(parse_centiseconds("12") == 1200);
  CHECK(parse_centiseconds("1.5") == 150);
  CHECK(parse_centiseconds("3.250") == 325);
  CHECK(throws([] { parse_centiseconds("1.234"); }));
  CHECK(throws([] { parse_centiseconds("abc"); }));
  CHECK(tau_from_cs(17466, 10, 65537) == 1747);  // 174.66 s -> 1746.6 -> 1747
  CHECK(tau_from_cs(17464, 10, 65537) == 1746);
  CHECK(tau_from_cs(17465, 10, 65537) == 1747);  // half up
  CHECK(tau_from_cs(655370 + 30, 10, 65537) == 3);  // 65540 units wraps to 3
  CHECK(floor_div(-1, 10) == -1 && floor_div(-10, 10) == -1 && floor_div(9, 10) == 0);

  // Plates.
  CHECK(normalize_plate("lea-1234") == "LEA1234");
  CHECK(normalize_plate("ICT AB 123") == "ICTAB123");
  CHECK(throws([] { normalize_plate("--"); }));

  // Tags: deterministic, key- and epoch-separated.
  Key32 s1{}, s2{};
  randombytes_buf(s1.data(), 32);
  randombytes_buf(s2.data(), 32);
  CHECK(plate_tag(epoch_key(s1, 5), "LEA1234") == plate_tag(epoch_key(s1, 5), "LEA1234"));
  CHECK(plate_tag(epoch_key(s1, 5), "LEA1234") != plate_tag(epoch_key(s1, 6), "LEA1234"));
  CHECK(plate_tag(epoch_key(s1, 5), "LEA1234") != plate_tag(epoch_key(s2, 5), "LEA1234"));
  CHECK(plate_tag(epoch_key(s1, 5), "LEA1234") != plate_tag(epoch_key(s1, 5), "LEA1235"));

  // Pasta: our explicit-nonce encryption equals the IAIK reference at its
  // fixed nonce (cross-check against the framework), round-trips, and
  // different nonces give different ciphertexts.
  for (uint64_t p : {65537ULL, 8088322049ULL}) {
    PastaKey k = random_key(p);
    std::vector<uint64_t> m(300);
    for (auto& w : m) w = random_field_element(p);
    PASTA_3::PASTA ref(k.words, p);
    CHECK(pasta_encrypt(k, 123456789, m) == ref.encrypt(m));
    auto c = pasta_encrypt(k, 42, m);
    CHECK(pasta_decrypt(k, 42, c) == m);
    CHECK(pasta_encrypt(k, 43, m) != c);
    for (auto w : c) CHECK(w < p);
  }
  CHECK(batch_nonce(0, 7) != batch_nonce(1, 7));
  CHECK(batch_nonce(0, 7) != batch_nonce(0, 8));

  // Evidence: serialise/seal round trip; wrong key fails.
  Key32 pk, sk, pk2, sk2;
  crypto_box_keypair(pk.data(), sk.data());
  crypto_box_keypair(pk2.data(), sk2.data());
  Evidence ev{"LEA-1234", "174.66", "B", "car", Bytes(5000)};
  randombytes_buf(ev.photo.data(), ev.photo.size());
  Bytes sealed = seal(evidence_serialize(ev), pk);
  Evidence back = evidence_parse(unseal(sealed, pk, sk));
  CHECK(back.plate == ev.plate && back.t == ev.t && back.camera == ev.camera &&
        back.vehicle_class == ev.vehicle_class && back.photo == ev.photo);
  CHECK(throws([&] { unseal(sealed, pk2, sk2); }));
  sealed[100] ^= 1;
  CHECK(throws([&] { unseal(sealed, pk, sk); }));

  // Encodings.
  Bytes raw = {0, 1, 2, 250, 255};
  CHECK(from_b64(to_b64(raw)) == raw);
  CHECK(from_hex(to_hex(raw.data(), raw.size())) == raw);

  if (failures) {
    std::cerr << failures << " check(s) failed\n";
    return 1;
  }
  std::cout << "test_roadside: all checks passed\n";
  return 0;
}
