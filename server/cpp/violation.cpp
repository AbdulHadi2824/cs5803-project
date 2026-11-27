#include "violation.h"

#include <map>
#include <stdexcept>
#include <utility>

#include "he_common.h"

using seal::Ciphertext;
using seal::Plaintext;

namespace roadside::he {

Ciphertext option_a(const seal::SEALContext& ctx, const seal::GaloisKeys& gk,
                    const Ciphertext& a_block, const std::vector<PairSlot>& pairs) {
  if (pairs.empty()) throw std::runtime_error("option_a: no pairs");
  seal::Evaluator ev(ctx);
  seal::BatchEncoder enc(ctx);
  const size_t slots = enc.slot_count();
  const uint64_t p = ctx.first_context_data()->parms().plain_modulus().value();

  std::vector<uint64_t> a_mask(slots, 0), theta(slots, 0), rv(slots, 0), ev_(slots, 0);
  // B records that sit in the same block and need the same shift share one
  // masked rotation.
  std::map<std::pair<const Ciphertext*, int>, std::vector<uint64_t>> groups;
  for (const auto& q : pairs) {
    if (q.a_slot >= kPastaT || q.b_slot >= kPastaT) throw std::runtime_error("option_a: slot >= 128");
    if (a_mask[q.a_slot]) throw std::runtime_error("option_a: A slot used twice");
    if (q.r == 0 || q.e >= q.r || q.r >= p || q.theta_m1 >= p)
      throw std::runtime_error("option_a: bad mask or threshold");
    a_mask[q.a_slot] = 1;
    theta[q.a_slot] = q.theta_m1;
    rv[q.a_slot] = q.r;
    ev_[q.a_slot] = q.e;
    // rotate_rows(+s) moves slot i+s to slot i, so s = b_slot - a_slot.
    const int shift = static_cast<int>(q.b_slot) - static_cast<int>(q.a_slot);
    auto& m = groups[{q.b_block, shift}];
    if (m.empty()) m.assign(slots, 0);
    m[q.b_slot] = 1;
  }

  auto encode = [&](const std::vector<uint64_t>& v) {
    Plaintext pt;
    enc.encode(v, pt);
    return pt;
  };

  // D = sum of aligned B words - A words: delta in the used slots, 0 elsewhere.
  Ciphertext acc;
  bool first = true;
  for (const auto& [key, mask] : groups) {
    Ciphertext t = *key.first;
    ev.multiply_plain_inplace(t, encode(mask));
    if (key.second != 0) ev.rotate_rows_inplace(t, key.second, gk);
    if (first) {
      acc = std::move(t);
      first = false;
    } else {
      ev.add_inplace(acc, t);
    }
  }
  Ciphertext a = a_block;
  ev.multiply_plain_inplace(a, encode(a_mask));
  ev.sub_inplace(acc, a);

  // m = r * ((theta - 1) - D) + e
  ev.negate_inplace(acc);
  ev.add_plain_inplace(acc, encode(theta));
  ev.multiply_plain_inplace(acc, encode(rv));
  ev.add_plain_inplace(acc, encode(ev_));
  return acc;
}

}  // namespace roadside::he
