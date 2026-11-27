#include "he_common.h"

#include <algorithm>

namespace roadside::he {

std::shared_ptr<seal::SEALContext> make_context(const BfvParams& bp) {
  seal::EncryptionParameters parms(seal::scheme_type::bfv);
  parms.set_poly_modulus_degree(bp.N);
  parms.set_coeff_modulus(seal::CoeffModulus::BFVDefault(bp.N));
  parms.set_plain_modulus(bp.p);
  auto ctx = std::make_shared<seal::SEALContext>(parms, true, seal::sec_level_type::tc128);
  if (!ctx->parameters_set())
    throw std::runtime_error(std::string("bad BFV parameters: ") + ctx->parameter_error_message());
  if (!ctx->first_context_data()->qualifiers().using_batching)
    throw std::runtime_error("plaintext modulus does not support batching");
  return ctx;
}

void write_params(const std::string& path, const BfvParams& bp) {
  std::ofstream f(path, std::ios::trunc);
  if (!f) throw std::runtime_error("cannot write " + path);
  f << "roadside-he-bfv v1\nN " << bp.N << "\np " << bp.p << "\n";
}

BfvParams read_params(const std::string& path) {
  std::ifstream f(path);
  if (!f) throw std::runtime_error("cannot read " + path);
  std::string magic, v, k1, k2;
  BfvParams bp;
  f >> magic >> v >> k1 >> bp.N >> k2 >> bp.p;
  if (magic != "roadside-he-bfv" || v != "v1" || k1 != "N" || k2 != "p" || !f)
    throw std::runtime_error("bad params file " + path);
  return bp;
}

std::vector<int> server_galois_steps() {
  std::vector<int> s = {0, -1, static_cast<int>(kPastaT)};  // 0 = column swap (mix)
  for (int k = 1; k < 8; ++k) s.push_back(-16 * k);         // BSGS giant steps (N1=16, N2=8)
  for (int e = 1; e <= static_cast<int>(kPastaT); e <<= 1) {  // alignment
    s.push_back(e);
    s.push_back(-e);
  }
  std::sort(s.begin(), s.end());
  s.erase(std::unique(s.begin(), s.end()), s.end());
  return s;
}

}  // namespace roadside::he
