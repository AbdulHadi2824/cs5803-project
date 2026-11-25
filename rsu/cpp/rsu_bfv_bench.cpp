// Baseline: the RSU encrypts timestamps directly with BFV (no Pasta), i.e.
// PROJECT_REFERENCE §8.1 configuration 3. One batched ciphertext carries a
// whole upload batch (up to N slots), which is the most favourable case for
// this baseline. Measures encryption time, ciphertext and public-key size,
// and peak memory, for one ring size per process run.
//
//   rsu_bfv_bench --n 4096|8192|16384 [--records 60] [--batches 50] [--json PATH]
#include <sys/resource.h>

#include <chrono>
#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>

#include "cli.h"
#include "seal/seal.h"

using namespace seal;
using Clock = std::chrono::steady_clock;

int main(int argc, char** argv) {
  roadside::Args a(argc, argv,
                   "usage: rsu_bfv_bench --n 4096|8192|16384 [--records 60] [--batches 50] "
                   "[--json PATH]\n");
  const size_t n = std::stoul(a.str("n", "16384"));
  const size_t records = std::stoul(a.str("records", "60"));
  const size_t batches = std::stoul(a.str("batches", "50"));

  EncryptionParameters parms(scheme_type::bfv);
  parms.set_poly_modulus_degree(n);
  parms.set_coeff_modulus(CoeffModulus::BFVDefault(n));  // 128-bit security
  parms.set_plain_modulus(65537);                       // same p as the HHE path (D11d)
  SEALContext ctx(parms);
  if (!ctx.parameters_set()) {
    std::cerr << "bad parameters: " << ctx.parameter_error_message() << "\n";
    return 1;
  }
  // Key generation stands in for provisioning: the RSU only receives pk.
  KeyGenerator kg(ctx);
  PublicKey pk;
  kg.create_public_key(pk);
  Encryptor enc(ctx, pk);
  BatchEncoder be(ctx);
  if (records > be.slot_count()) {
    std::cerr << "records > slots\n";
    return 1;
  }

  std::vector<uint64_t> slots(be.slot_count(), 0);
  double enc_us = 0;
  size_t ct_none = 0, ct_def = 0;
  for (size_t b = 0; b < batches; ++b) {
    for (size_t i = 0; i < records; ++i) slots[i] = (b * 977 + i * 131) % 65537;  // any taus
    auto t0 = Clock::now();
    Plaintext pt;
    be.encode(slots, pt);
    Ciphertext ct;
    enc.encrypt(pt, ct);
    enc_us += std::chrono::duration<double, std::micro>(Clock::now() - t0).count();
    ct_none = static_cast<size_t>(ct.save_size(compr_mode_type::none));
    ct_def = static_cast<size_t>(ct.save_size(Serialization::compr_mode_default));
  }
  const size_t pk_bytes = static_cast<size_t>(pk.save_size(Serialization::compr_mode_default));
  struct rusage ru{};
  getrusage(RUSAGE_SELF, &ru);

  const double per_batch = enc_us / batches;
  std::cout << "BFV N=" << n << " (" << CoeffModulus::BFVDefault(n).size() << " primes), "
            << records << " records per batch\n"
            << "  encrypt one batch: " << per_batch << " us (" << per_batch / records
            << " us per vehicle)\n"
            << "  ciphertext per batch: " << ct_none << " B raw, " << ct_def << " B default compr ("
            << double(ct_def) / records << " B per vehicle)\n"
            << "  public key stored on RSU: " << pk_bytes << " B\n"
            << "  peak RSS " << roadside::peak_rss_kib() << " KiB\n";
  const std::string json = a.str("json", "");
  if (!json.empty()) {
    std::ofstream j(json, std::ios::trunc);
    j << "{\"n\":" << n << ",\"records\":" << records << ",\"batches\":" << batches
      << ",\"encrypt_us_per_batch\":" << per_batch << ",\"ct_bytes_raw\":" << ct_none
      << ",\"ct_bytes_compressed\":" << ct_def << ",\"pk_bytes\":" << pk_bytes
      << ",\"peak_rss_kib\":" << roadside::peak_rss_kib() << "}\n";
  }
  return 0;
}
