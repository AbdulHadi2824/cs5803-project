// Port of the IAIK hybrid-HE-framework's Pasta-3 SEAL decryption circuit
// (ciphers/pasta_3/seal/pasta_3_seal.cpp, MIT licence); see transcipher.h.
#include "transcipher.h"

#include <algorithm>
#include <stdexcept>

#include "pasta_3/plain/pasta_3_plain.h"

using seal::Ciphertext;
using seal::Plaintext;

namespace roadside::he {

namespace {
constexpr uint64_t kBsgsN1 = 16;
constexpr uint64_t kBsgsN2 = 8;
constexpr size_t T = PASTA_3::PASTA_T;
static_assert(T == kPastaT, "Pasta-3 block size");
static_assert(kBsgsN1 * kBsgsN2 == T, "BSGS split");
}  // namespace

Ciphertext encrypt_pasta_key(const seal::SEALContext& ctx, const seal::PublicKey& pk,
                             const std::vector<uint64_t>& key) {
  if (key.size() != 2 * T) throw std::runtime_error("Pasta-3 key must have 256 words");
  seal::BatchEncoder enc(ctx);
  seal::Encryptor encryptor(ctx, pk);
  const size_t half = enc.slot_count() / 2;
  std::vector<uint64_t> v(half + T, 0);
  for (size_t i = 0; i < T; ++i) {
    v[i] = key[i];
    v[i + half] = key[i + T];
  }
  Plaintext pt;
  enc.encode(v, pt);
  Ciphertext ct;
  encryptor.encrypt(pt, ct);
  return ct;
}

PastaTranscipher::PastaTranscipher(const seal::SEALContext& ctx, const seal::RelinKeys& rk,
                                   const seal::GaloisKeys& gk, const Ciphertext& enc_key)
    : ev_(ctx), enc_(ctx), rk_(rk), gk_(gk), key_(enc_key) {
  p_ = ctx.first_context_data()->parms().plain_modulus().value();
  slots_ = enc_.slot_count();
  half_ = slots_ / 2;
  if (T * 2 != slots_ && T * 4 > slots_) throw std::runtime_error("too few slots for Pasta-3");
}

Ciphertext PastaTranscipher::decrypt_block(uint64_t nonce, uint64_t counter,
                                           const std::vector<uint64_t>& words) const {
  if (words.empty() || words.size() > T) throw std::runtime_error("block must have 1..128 words");
  PASTA_3::Pasta pasta(p_);  // only the public matrix / round-constant generator
  pasta.init_shake(nonce, counter);
  Ciphertext state = key_;

  for (uint64_t r = 1; r <= PASTA_3::PASTA_R; ++r) {
    auto mat1 = pasta.get_random_matrix();
    auto mat2 = pasta.get_random_matrix();
    auto rc = pasta.get_rc_vec(half_);
    matmul(state, mat1, mat2);
    add_rc(state, rc);
    mix(state);
    if (r == PASTA_3::PASTA_R)
      sbox_cube(state);
    else
      sbox_feistel(state);
  }
  auto mat1 = pasta.get_random_matrix();
  auto mat2 = pasta.get_random_matrix();
  auto rc = pasta.get_rc_vec(half_);
  matmul(state, mat1, mat2);
  add_rc(state, rc);
  mix(state);

  // state = Enc(keystream); plaintext = ciphertext words - keystream.
  Plaintext c;
  enc_.encode(words, c);
  ev_.negate_inplace(state);
  ev_.add_plain_inplace(state, c);
  return state;
}

void PastaTranscipher::add_rc(Ciphertext& state, const std::vector<uint64_t>& rc) const {
  Plaintext pt;
  enc_.encode(rc, pt);
  ev_.add_plain_inplace(state, pt);
}

void PastaTranscipher::mix(Ciphertext& state) const {
  Ciphertext tmp;
  ev_.rotate_columns(state, gk_, tmp);
  ev_.add_inplace(tmp, state);
  ev_.add_inplace(state, tmp);
}

void PastaTranscipher::sbox_cube(Ciphertext& state) const {
  ev_.exponentiate_inplace(state, 3, rk_);
}

void PastaTranscipher::sbox_feistel(Ciphertext& state) const {
  Ciphertext rot;
  ev_.rotate_rows(state, -1, gk_, rot);
  std::vector<uint64_t> mask(T + half_, 1);
  mask[0] = 0;
  mask[half_] = 0;
  for (size_t i = T; i < half_; ++i) mask[i] = 0;
  Plaintext m;
  enc_.encode(mask, m);
  ev_.multiply_plain_inplace(rot, m);  // rot = 0, x_1, ..., x_(t-1)
  ev_.square_inplace(rot);
  ev_.relinearize_inplace(rot, rk_);
  ev_.add_inplace(state, rot);  // x_1, x_1^2 + x_2, ..., x_(t-1)^2 + x_t
}

void PastaTranscipher::matmul(Ciphertext& state, const Mat& mat1, const Mat& mat2) const {
  // Babystep-giantstep diagonal method, both 128x128 matrices at once (mat1
  // on row 0, mat2 on row 1). Identical to upstream babystep_giantstep.
  std::vector<Plaintext> matrix;
  matrix.reserve(T);
  for (uint64_t i = 0; i < T; ++i) {
    std::vector<uint64_t> diag, tmp;
    diag.reserve(half_ + T);
    tmp.reserve(T);
    const uint64_t k = i / kBsgsN1;
    for (uint64_t j = 0; j < T; ++j) {
      diag.push_back(mat1[j][(j + T - i) % T]);
      tmp.push_back(mat2[j][(j + T - i) % T]);
    }
    if (k) {
      std::rotate(diag.begin(), diag.begin() + k * kBsgsN1, diag.end());
      std::rotate(tmp.begin(), tmp.begin() + k * kBsgsN1, tmp.end());
    }
    if (half_ != T) {  // non-fully-packed rotations
      diag.resize(half_, 0);
      tmp.resize(half_, 0);
      for (uint64_t m = 0; m < k * kBsgsN1; ++m) {
        const uint64_t src = T - 1 - m, dst = half_ - 1 - m;
        diag[dst] = diag[src];
        diag[src] = 0;
        tmp[dst] = tmp[src];
        tmp[src] = 0;
      }
    }
    diag.resize(slots_, 0);
    for (size_t j = half_; j < slots_; ++j) diag[j] = tmp[j - half_];
    Plaintext row;
    enc_.encode(diag, row);
    matrix.push_back(std::move(row));
  }

  if (half_ != T) {
    Ciphertext rot;
    ev_.rotate_rows(state, static_cast<int>(T), gk_, rot);
    ev_.add_inplace(state, rot);
  }

  std::vector<Ciphertext> rot(kBsgsN1);
  rot[0] = state;
  for (uint64_t j = 1; j < kBsgsN1; ++j) ev_.rotate_rows(rot[j - 1], -1, gk_, rot[j]);

  Ciphertext outer, inner, temp;
  for (uint64_t k = 0; k < kBsgsN2; ++k) {
    ev_.multiply_plain(rot[0], matrix[k * kBsgsN1], inner);
    for (uint64_t j = 1; j < kBsgsN1; ++j) {
      ev_.multiply_plain(rot[j], matrix[k * kBsgsN1 + j], temp);
      ev_.add_inplace(inner, temp);
    }
    if (k == 0) {
      outer = inner;
    } else {
      ev_.rotate_rows_inplace(inner, -static_cast<int>(k * kBsgsN1), gk_);
      ev_.add_inplace(outer, inner);
    }
  }
  state = outer;
}

}  // namespace roadside::he
