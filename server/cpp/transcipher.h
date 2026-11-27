// Pasta-3 -> BFV transciphering with an explicit nonce (E3).
//
// This is a port of PASTA_3::PASTA_SEAL::HE_decrypt from the IAIK
// hybrid-HE-framework (MIT licence, Graz University of Technology), pinned at
// commit dafd7e7 (D1, D9). Changes from upstream:
//   * the nonce and block counter are parameters (upstream hard-codes
//     nonce = 123456789, which would make every batch reuse one keystream);
//   * the class holds only public material (BFV.Enc(K), relinearisation and
//     Galois keys), so the server never has the BFV secret key or the Pasta
//     key in the clear;
//   * BSGS matrix multiplication only, no progress printing.
// tests/test_transcipher.cpp checks it against the plain Pasta-3 cipher.
#pragma once

#include <seal/seal.h>

#include <cstdint>
#include <vector>

#include "he_common.h"

namespace roadside::he {

// BFV.Enc(K) in the framework's layout: key words 0..127 in row-0 slots
// 0..127, words 128..255 in row-1 slots 0..127.
seal::Ciphertext encrypt_pasta_key(const seal::SEALContext& ctx, const seal::PublicKey& pk,
                                   const std::vector<uint64_t>& key);

class PastaTranscipher {
 public:
  PastaTranscipher(const seal::SEALContext& ctx, const seal::RelinKeys& rk,
                   const seal::GaloisKeys& gk, const seal::Ciphertext& enc_key);

  // Homomorphically decrypts one Pasta-3 block (<= 128 words) encrypted under
  // (nonce, counter). Slot i < words.size() of the result holds plaintext word
  // i; every other slot holds garbage and must be masked before use.
  // Thread-safe: may be called concurrently for different blocks.
  seal::Ciphertext decrypt_block(uint64_t nonce, uint64_t counter,
                                 const std::vector<uint64_t>& words) const;

 private:
  using Mat = std::vector<std::vector<uint64_t>>;
  void matmul(seal::Ciphertext& state, const Mat& mat1, const Mat& mat2) const;
  void add_rc(seal::Ciphertext& state, const std::vector<uint64_t>& rc) const;
  void mix(seal::Ciphertext& state) const;
  void sbox_feistel(seal::Ciphertext& state) const;
  void sbox_cube(seal::Ciphertext& state) const;

  seal::Evaluator ev_;
  seal::BatchEncoder enc_;
  const seal::RelinKeys& rk_;
  const seal::GaloisKeys& gk_;
  const seal::Ciphertext& key_;
  uint64_t p_;
  size_t slots_, half_;
};

}  // namespace roadside::he
