// Decryption authority (DA) key generation. DA keeps the BFV secret key; the
// server gets only public material (public key, relinearisation and Galois
// keys). The public key is also what provisioning uses to make BFV.Enc(K).
#include <filesystem>
#include <iostream>

#include "../../rsu/cpp/cli.h"
#include "../../server/cpp/he_common.h"

using namespace roadside;
using namespace roadside::he;
namespace fs = std::filesystem;

int main(int argc, char** argv) {
  Args a(argc, argv,
         "usage: da_keygen --da DIR --server DIR [--N 16384] [--p 65537]\n"
         "  DA dir:     bfv.params, bfv.sk (secret)\n"
         "  server dir: bfv.params, bfv.pk, bfv.rk, bfv.gk\n");
  try {
    BfvParams bp;
    bp.N = static_cast<size_t>(a.num("N", 16384));
    bp.p = std::stoull(a.str("p", "65537"));
    const fs::path da = a.str("da"), sv = a.str("server");
    fs::create_directories(da);
    fs::create_directories(sv);
    auto ctx = make_context(bp);
    seal::KeyGenerator kg(*ctx);

    write_params((da / "bfv.params").string(), bp);
    save_obj((da / "bfv.sk").string(), kg.secret_key());
    fs::permissions(da / "bfv.sk", fs::perms::owner_read | fs::perms::owner_write,
                    fs::perm_options::replace);

    write_params((sv / "bfv.params").string(), bp);
    save_obj((sv / "bfv.pk").string(), kg.create_public_key());
    save_obj((sv / "bfv.rk").string(), kg.create_relin_keys());
    const auto steps = server_galois_steps();
    save_obj((sv / "bfv.gk").string(), kg.create_galois_keys(steps));

    std::cout << "DA keys: N=" << bp.N << " p=" << bp.p << ", " << steps.size()
              << " Galois steps; server keys " << fs::file_size(sv / "bfv.gk") / (1 << 20)
              << " MiB (Galois) + " << fs::file_size(sv / "bfv.rk") / (1 << 20) << " MiB (relin)\n";
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 1;
  }
  return 0;
}
