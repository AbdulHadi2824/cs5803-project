// Tests for the server's HE path (takes ~15-30 s: two real N=16384 blocks).
//  1. transcipher: our nonce-parameterised port decrypts blocks made by the
//     RSU's plain Pasta-3 (full and partial blocks, two different nonces);
//  2. option_a: aligned pairs give exactly m = r(theta-1-delta)+e mod p in
//     the A slots and 0 everywhere else, including after the modulus switch
//     the server does before sending to DA.
#include <sodium.h>

#include <iostream>
#include <set>

#include "../../rsu/cpp/roadside.h"
#include "he_common.h"
#include "transcipher.h"
#include "violation.h"

using namespace roadside;
using namespace roadside::he;

static int failures = 0;
#define CHECK(c)                                                         \
  do {                                                                   \
    if (!(c)) {                                                          \
      std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " #c "\n"; \
      ++failures;                                                        \
    }                                                                    \
  } while (0)

int main() {
  init_crypto();
  const BfvParams bp;  // N=16384, p=65537
  auto ctx = make_context(bp);
  seal::KeyGenerator kg(*ctx);
  seal::PublicKey pk;
  kg.create_public_key(pk);
  seal::RelinKeys rk;
  kg.create_relin_keys(rk);
  seal::GaloisKeys gk;
  kg.create_galois_keys(server_galois_steps(), gk);
  seal::Decryptor dec(*ctx, kg.secret_key());
  seal::BatchEncoder enc(*ctx);
  seal::Evaluator ev(*ctx);
  auto decrypt = [&](const seal::Ciphertext& c) {
    seal::Plaintext pt;
    dec.decrypt(c, pt);
    std::vector<uint64_t> v;
    enc.decode(pt, v);
    return v;
  };

  PastaKey key;
  key.p = bp.p;
  for (size_t i = 0; i < kPastaKeyWords; ++i) key.words.push_back(random_field_element(bp.p));
  const auto enc_key = encrypt_pasta_key(*ctx, pk, key.words);
  const PastaTranscipher tc(*ctx, rk, gk, enc_key);

  // A: a full block; B: a partial block (20 words) under another nonce.
  std::vector<uint64_t> mA(128), mB(20);
  for (auto& x : mA) x = random_field_element(bp.p);
  for (auto& x : mB) x = random_field_element(bp.p);
  const uint64_t nA = batch_nonce(0, 5), nB = batch_nonce(1, 7);
  const auto cA = pasta_encrypt(key, nA, mA), cB = pasta_encrypt(key, nB, mB);

  const auto hA = tc.decrypt_block(nA, 0, cA);
  const auto hB = tc.decrypt_block(nB, 0, cB);
  std::cout << "noise budget after transcipher: " << dec.invariant_noise_budget(hA) << " / "
            << dec.invariant_noise_budget(hB) << " bits\n";
  const auto vA = decrypt(hA), vB = decrypt(hB);
  for (size_t i = 0; i < mA.size(); ++i) CHECK(vA[i] == mA[i]);
  for (size_t i = 0; i < mB.size(); ++i) CHECK(vB[i] == mB[i]);
  // Wrong nonce must not decrypt (the bug E3 guards against).
  const auto vBad = decrypt(tc.decrypt_block(nB + 1, 0, cB));
  size_t same = 0;
  for (size_t i = 0; i < mB.size(); ++i) same += vBad[i] == mB[i];
  CHECK(same < 3);

  // Option A with shifts 0, +19, -127, a shared shift group, and both signs.
  struct P { size_t a, b; };
  const std::vector<P> layout = {{0, 0}, {0 + 1, 19}, {127, 0}, {40, 5}, {41, 6}, {100, 12}};
  std::vector<PairSlot> pairs;
  std::set<size_t> used;
  for (const auto& q : layout) {
    PairSlot s;
    s.a_slot = q.a;
    s.b_block = &hB;
    s.b_slot = q.b;
    s.theta_m1 = random_field_element(bp.p);
    s.r = 1 + randombytes_uniform(27);
    s.e = randombytes_uniform(static_cast<uint32_t>(s.r));
    pairs.push_back(s);
    used.insert(q.a);
  }
  // As the server does: align at 3 primes, send at 1.
  seal::Ciphertext hA3 = hA, hB3 = hB;
  ev.mod_switch_to_inplace(hA3, level_with_primes(*ctx, 3));
  ev.mod_switch_to_inplace(hB3, level_with_primes(*ctx, 3));
  std::cout << "noise budget at 3 primes: " << dec.invariant_noise_budget(hA3) << " bits\n";
  for (auto& s : pairs) s.b_block = &hB3;
  auto m = option_a(*ctx, gk, hA3, pairs);
  ev.mod_switch_to_inplace(m, level_with_primes(*ctx, 1));
  CHECK(m.coeff_modulus_size() == 1);
  const int budget = dec.invariant_noise_budget(m);
  std::cout << "noise budget of result at last level: " << budget << " bits\n";
  CHECK(budget > 0);
  const auto vm = decrypt(m);
  for (const auto& s : pairs) {
    const uint64_t p = bp.p;
    const uint64_t delta = (mB[s.b_slot] + p - mA[s.a_slot]) % p;
    const uint64_t x = (s.theta_m1 + p - delta) % p;
    const uint64_t expect = (s.r * x + s.e) % p;
    CHECK(vm[s.a_slot] == expect);
  }
  for (size_t i = 0; i < vm.size(); ++i)
    if (!used.count(i)) CHECK(vm[i] == 0);

  // Sign rule DA uses, on small in-range values.
  CHECK(centered(0, 65537) == 0);
  CHECK(centered(32768, 65537) == 32768);
  CHECK(centered(32769, 65537) == -32768);
  CHECK(centered(65536, 65537) == -1);

  if (failures) {
    std::cerr << failures << " check(s) failed\n";
    return 1;
  }
  std::cout << "test_he: all checks passed\n";
  return 0;
}
