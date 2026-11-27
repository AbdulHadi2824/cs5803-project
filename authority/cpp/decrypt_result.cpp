// Decryption authority (DA): decrypt the server's Option A result ciphertexts
// and return only one bit per listed slot (1 = violation). DA never sees the
// transciphered timestamps, only m = r(theta - 1 - delta) + e (D11f leak).
//
// Output (to the server): lines "<result> <slot> <bit>".
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>

#include "../../rsu/cpp/cli.h"
#include "../../server/cpp/he_common.h"

using namespace roadside;
using namespace roadside::he;
namespace fs = std::filesystem;

int main(int argc, char** argv) {
  Args a(argc, argv,
         "usage: decrypt_result --da DIR --in DIR --out FILE\n"
         "  reads DIR/result_<k>.ct and .slots from the server\n");
  try {
    const fs::path da = a.str("da"), in = a.str("in");
    const BfvParams bp = read_params((da / "bfv.params").string());
    auto ctx = make_context(bp);
    const auto sk = load_obj<seal::SecretKey>((da / "bfv.sk").string(), *ctx);
    seal::Decryptor dec(*ctx, sk);
    seal::BatchEncoder enc(*ctx);

    std::ofstream out(a.str("out"), std::ios::trunc);
    if (!out) throw std::runtime_error("cannot write " + a.str("out"));
    size_t results = 0, bits = 0, ones = 0;
    int min_budget = std::numeric_limits<int>::max();
    for (size_t k = 0;; ++k) {
      const fs::path ct_path = in / ("result_" + std::to_string(k) + ".ct");
      if (!fs::exists(ct_path)) break;
      const auto ct = load_obj<seal::Ciphertext>(ct_path.string(), *ctx);
      const int budget = dec.invariant_noise_budget(ct);
      min_budget = std::min(min_budget, budget);
      if (budget <= 0) throw std::runtime_error(ct_path.string() + ": noise budget exhausted");
      seal::Plaintext pt;
      dec.decrypt(ct, pt);
      std::vector<uint64_t> v;
      enc.decode(pt, v);
      std::ifstream sf(in / ("result_" + std::to_string(k) + ".slots"));
      size_t slot;
      while (sf >> slot) {
        if (slot >= v.size()) throw std::runtime_error("slot out of range");
        const int bit = centered(v[slot], bp.p) >= 0 ? 1 : 0;
        out << k << " " << slot << " " << bit << "\n";
        ++bits;
        ones += bit;
      }
      ++results;
    }
    std::cout << "DA: " << results << " result ciphertexts, " << bits << " decisions (" << ones
              << " violations); min noise budget " << (results ? min_budget : 0) << " bits\n";
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 1;
  }
  return 0;
}
