// BFV setup shared by the server, the decryption authority and provisioning:
// parameters, the Galois steps the server needs, and SEAL object files.
#pragma once

#include <seal/seal.h>

#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace roadside::he {

constexpr size_t kPastaT = 128;  // Pasta-3 block size (words per block)

struct BfvParams {
  size_t N = 16384;    // D11d
  uint64_t p = 65537;  // D11d
};

// BFV context with SEAL's default 128-bit coefficient modulus for N, as the
// IAIK framework's create_context does for N < 65536.
std::shared_ptr<seal::SEALContext> make_context(const BfvParams& bp);

void write_params(const std::string& path, const BfvParams& bp);
BfvParams read_params(const std::string& path);

// Galois steps for the server: the Pasta-3 transcipher (BSGS matmul and the
// column swap) plus +-2^k up to one Pasta block, so SEAL can do any row
// rotation by |s| < 128 (pair alignment) as a short NAF chain.
std::vector<int> server_galois_steps();

template <class T>
void save_obj(const std::string& path, const T& obj) {
  std::ofstream f(path, std::ios::binary | std::ios::trunc);
  if (!f) throw std::runtime_error("cannot write " + path);
  obj.save(f);
  if (!f) throw std::runtime_error("write failed: " + path);
}

template <class T>
T load_obj(const std::string& path, const seal::SEALContext& ctx) {
  std::ifstream f(path, std::ios::binary);
  if (!f) throw std::runtime_error("cannot read " + path);
  T obj;
  obj.load(ctx, f);
  return obj;
}

// parms_id of the level that has `primes` data primes left (1 = last level).
// Clamped to the available chain; 0 means the first (top) level.
inline seal::parms_id_type level_with_primes(const seal::SEALContext& ctx, size_t primes) {
  auto c = ctx.first_context_data();
  if (primes == 0) return c->parms_id();
  while (c->next_context_data() && c->parms().coeff_modulus().size() > primes)
    c = c->next_context_data();
  return c->parms_id();
}

// Centered representative of v mod p, in (-p/2, p/2].
inline int64_t centered(uint64_t v, uint64_t p) {
  return v > p / 2 ? static_cast<int64_t>(v) - static_cast<int64_t>(p) : static_cast<int64_t>(v);
}

}  // namespace roadside::he
