// Option A violation check (PROJECT_REFERENCE §6.2, D11f): masked sign reveal.
//
// For each uncertain pair k the server builds, in the slot of the A record,
//     m_k = r_k * (theta_k - 1 - delta_k) + e_k   (mod p),
// where delta_k = tau_B - tau_A, 1 <= r_k <= r_max and 0 <= e_k < r_k are
// fresh random values. DA decrypts and reports only the sign:
//     m_k >= 0 (centered)  <=>  delta_k < theta_k  <=>  violation.
// This is exact as long as |m_k| < p/2, which join.py guarantees by choosing
// r_max from the batch-timing bound on delta. DA still sees m_k, i.e. the
// travel time up to the factor r_k: a documented leak, never claimed private.
#pragma once

#include <seal/seal.h>

#include <cstdint>
#include <vector>

namespace roadside::he {

struct PairSlot {
  size_t a_slot;                    // slot of the A record in its block (0..127)
  const seal::Ciphertext* b_block;  // transciphered block holding the B record
  size_t b_slot;                    // slot of the B record in that block
  uint64_t theta_m1;                // (theta - 1) mod p, theta in 0.1 s units
  uint64_t r, e;                    // mask: 1 <= r, 0 <= e < r
};

// Returns m in the pairs' A slots and 0 in every other slot. a_block and
// b_block are transcipher outputs (garbage outside the used slots is masked
// away). Galois keys must allow row rotations by |b_slot - a_slot| < 128.
seal::Ciphertext option_a(const seal::SEALContext& ctx, const seal::GaloisKeys& gk,
                          const seal::Ciphertext& a_block, const std::vector<PairSlot>& pairs);

}  // namespace roadside::he
