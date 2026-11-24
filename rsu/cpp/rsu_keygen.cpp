// Provision one section: HMAC master key, Pasta-3 key, police key pair.
// In deployment each party would get only its own part; the prototype writes
// everything to one directory (gitignored) and each tool loads what it needs.
#include <sodium.h>

#include <iostream>

#include "cli.h"
#include "roadside.h"

using namespace roadside;

int main(int argc, char** argv) {
  Args a(argc, argv,
         "usage: rsu_keygen --out DIR [--p 65537]\n"
         "  writes section.key, pasta.key, police.pk, police.sk into DIR\n");
  try {
    init_crypto();
    Keys k;
    k.pasta.p = std::stoull(a.str("p", "65537"));
    randombytes_buf(k.section.data(), k.section.size());
    for (size_t i = 0; i < kPastaKeyWords; ++i) k.pasta.words.push_back(random_field_element(k.pasta.p));
    crypto_box_keypair(k.police_pk.data(), k.police_sk.data());
    k.has_sk = true;
    write_keys(a.str("out"), k);
    std::cout << "wrote keys to " << a.str("out") << " (p = " << k.pasta.p << ")\n";
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 1;
  }
  return 0;
}
