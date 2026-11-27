// Provisioning step (run once per section, by whoever runs rsu_keygen):
// encrypt the section's Pasta-3 key under DA's BFV public key, giving the
// server BFV.Enc(K) for transciphering (PROJECT_REFERENCE §6.1).
#include <filesystem>
#include <iostream>

#include "../../rsu/cpp/cli.h"
#include "../../rsu/cpp/roadside.h"
#include "he_common.h"
#include "transcipher.h"

using namespace roadside;
using namespace roadside::he;
namespace fs = std::filesystem;

int main(int argc, char** argv) {
  Args a(argc, argv,
         "usage: encrypt_pasta_key --rsu-keys DIR --server DIR\n"
         "  reads DIR/pasta.key and SERVER/bfv.params + bfv.pk,\n"
         "  writes SERVER/pasta_key.bfv\n");
  try {
    init_crypto();
    const fs::path sdir = a.str("server");
    const Keys keys = load_keys(a.str("rsu-keys"), false);
    const BfvParams bp = read_params((sdir / "bfv.params").string());
    if (keys.pasta.p != bp.p) throw std::runtime_error("Pasta p differs from BFV plaintext modulus");
    auto ctx = make_context(bp);
    const auto pk = load_obj<seal::PublicKey>((sdir / "bfv.pk").string(), *ctx);
    save_obj((sdir / "pasta_key.bfv").string(), encrypt_pasta_key(*ctx, pk, keys.pasta.words));
    std::cout << "wrote " << (sdir / "pasta_key.bfv").string() << "\n";
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 1;
  }
  return 0;
}
