// Server S, HE part: transcipher the Pasta blocks that hold uncertain pairs and
// build one Option A result ciphertext per A block for the decryption
// authority (DA).
//
// Input:  the jobs file from `python -m server.join` (uncertain pairs only)
//         plus the server's key directory (BFV params, relin/Galois keys,
//         BFV.Enc(Pasta key)); S never holds a secret key.
// Output: result_<k>.ct   ciphertext for DA
//         result_<k>.slots slot numbers DA should read (one per line)
//         he_map.tsv      S-private: k, slot -> pair id (for server.release)
//         server_stats.json
#include <sodium.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <thread>

#include "../../rsu/cpp/cli.h"
#include "../../rsu/cpp/roadside.h"
#include "he_common.h"
#include "transcipher.h"
#include "violation.h"

using namespace roadside;
using namespace roadside::he;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

namespace {

struct Job {
  uint64_t p = 0, r_max = 0;
  std::map<std::string, std::string> batch_path;  // bid -> path
  struct Pair {
    std::string pid, a_bid, b_bid;
    size_t a_idx, b_idx;
    int64_t theta;
  };
  std::vector<Pair> pairs;
};

void need(bool ok, const std::string& msg) {
  if (!ok) throw std::runtime_error(msg);
}

Job read_jobs(const std::string& path) {
  std::ifstream f(path);
  need(f.good(), "cannot read " + path);
  std::string line;
  std::getline(f, line);
  need(line == "roadside-he-jobs v1", "jobs: bad magic");
  const fs::path base = fs::path(path).parent_path();
  Job j;
  while (std::getline(f, line)) {
    if (line.empty() || line[0] == '#') continue;
    std::istringstream ls(line);
    std::string kind;
    ls >> kind;
    if (kind == "p") {
      ls >> j.p;
    } else if (kind == "r_max") {
      ls >> j.r_max;
    } else if (kind == "batch") {
      std::string bid, rel;
      ls >> bid;
      std::getline(ls >> std::ws, rel);
      fs::path bp(rel);
      j.batch_path[bid] = (bp.is_absolute() ? bp : base / bp).string();
    } else if (kind == "pair") {
      Job::Pair q;
      ls >> q.pid >> q.a_bid >> q.a_idx >> q.b_bid >> q.b_idx >> q.theta;
      need(static_cast<bool>(ls), "jobs: bad pair line: " + line);
      j.pairs.push_back(q);
    } else {
      need(false, "jobs: unknown line: " + line);
    }
  }
  need(j.p > 1 && j.r_max >= 1, "jobs: missing p or r_max");
  return j;
}

using BlockKey = std::pair<std::string, size_t>;  // (batch id, Pasta block index)
using Group = std::pair<BlockKey, std::vector<std::pair<PairSlot, std::string>>>;

template <class Fn>
void run_pool(unsigned threads, size_t jobs, Fn fn) {
  std::atomic<size_t> next{0};
  std::vector<std::thread> pool;
  for (unsigned t = 0; t < std::min<size_t>(threads, jobs); ++t)
    pool.emplace_back([&]() {
      for (size_t i; (i = next++) < jobs;) fn(i);
    });
  for (auto& th : pool) th.join();
}

double secs_since(Clock::time_point t) {
  return std::chrono::duration<double>(Clock::now() - t).count();
}

}  // namespace

int main(int argc, char** argv) {
  Args a(argc, argv,
         "usage: server_violation --server DIR --jobs FILE --out DIR\n"
         "         [--threads 0 (= all cores)] [--align-primes 3] [--levels-left 1]\n"
         "  --align-primes: modulus-switch each transciphered block down to this many\n"
         "                  primes before the Option A step (faster; 0 = no switch)\n"
         "  --levels-left:  modulus-switch each result down to this many primes\n"
         "                  before sending it to DA (smaller upload; 0 = no switch)\n");
  try {
    roadside::init_crypto();
    const fs::path sdir = a.str("server");
    const fs::path out = a.str("out");
    fs::create_directories(out);
    unsigned threads = static_cast<unsigned>(a.num("threads", 0));
    if (threads == 0) threads = std::max(1u, std::thread::hardware_concurrency());
    const size_t align_primes = static_cast<size_t>(a.num("align-primes", 3));
    const size_t levels_left = static_cast<size_t>(a.num("levels-left", 1));

    const auto t0 = Clock::now();
    const BfvParams bp = read_params((sdir / "bfv.params").string());
    auto ctx = make_context(bp);
    const auto rk = load_obj<seal::RelinKeys>((sdir / "bfv.rk").string(), *ctx);
    const auto gk = load_obj<seal::GaloisKeys>((sdir / "bfv.gk").string(), *ctx);
    const auto enc_key = load_obj<seal::Ciphertext>((sdir / "pasta_key.bfv").string(), *ctx);
    const double load_s = secs_since(t0);

    const Job job = read_jobs(a.str("jobs"));
    need(job.p == bp.p, "jobs p differs from BFV plaintext modulus");

    // Which Pasta blocks are needed, and the batch headers that hold them.
    std::map<std::string, Batch> batches;
    std::map<BlockKey, size_t> block_index;
    std::vector<BlockKey> blocks;
    auto use_block = [&](const std::string& bid, size_t idx) {
      if (!batches.count(bid)) {
        need(job.batch_path.count(bid), "jobs: unknown batch id " + bid);
        Batch b = read_batch(job.batch_path.at(bid), false);
        need(b.p == bp.p, "batch p differs from BFV plaintext modulus");
        batches.emplace(bid, std::move(b));
      }
      need(idx < batches.at(bid).ct.size(), "jobs: record index out of range in batch " + bid);
      BlockKey k{bid, idx / kPastaT};
      if (block_index.emplace(k, blocks.size()).second) blocks.push_back(k);
    };
    for (const auto& q : job.pairs) {
      use_block(q.a_bid, q.a_idx);
      use_block(q.b_bid, q.b_idx);
    }

    // Transcipher every needed block, in parallel, then drop to the
    // alignment level (cheaper rotations; the noise budget survives).
    const PastaTranscipher tc(*ctx, rk, gk, enc_key);
    const seal::Evaluator ev(*ctx);
    const auto align_id = level_with_primes(*ctx, align_primes);
    std::vector<seal::Ciphertext> plain(blocks.size());
    std::vector<double> block_s(blocks.size());
    const auto t1 = Clock::now();
    run_pool(threads, blocks.size(), [&](size_t i) {
      const auto& [bid, blk] = blocks[i];
      const Batch& b = batches.at(bid);
      const size_t lo = blk * kPastaT, hi = std::min(b.ct.size(), lo + kPastaT);
      std::vector<uint64_t> words(b.ct.begin() + lo, b.ct.begin() + hi);
      const auto s = Clock::now();
      plain[i] = tc.decrypt_block(b.nonce, blk, words);
      ev.mod_switch_to_inplace(plain[i], align_id);
      block_s[i] = secs_since(s);
    });
    const double transcipher_wall_s = secs_since(t1);

    // Option A, one result ciphertext per A block. Fresh masks per pair.
    std::map<BlockKey, std::vector<std::pair<PairSlot, std::string>>> by_a;
    for (const auto& q : job.pairs) {
      PairSlot ps;
      ps.a_slot = q.a_idx % kPastaT;
      ps.b_block = &plain[block_index.at({q.b_bid, q.b_idx / kPastaT})];
      ps.b_slot = q.b_idx % kPastaT;
      const int64_t pm = static_cast<int64_t>(bp.p);
      ps.theta_m1 = static_cast<uint64_t>((((q.theta - 1) % pm) + pm) % pm);
      ps.r = 1 + randombytes_uniform(static_cast<uint32_t>(job.r_max));
      ps.e = randombytes_uniform(static_cast<uint32_t>(ps.r));
      by_a[{q.a_bid, q.a_idx / kPastaT}].push_back({ps, q.pid});
    }
    const std::vector<Group> groups(by_a.begin(), by_a.end());
    std::vector<seal::Ciphertext> results(groups.size());
    const auto out_id = level_with_primes(*ctx, levels_left);
    const auto t2 = Clock::now();
    run_pool(threads, groups.size(), [&](size_t g) {
      std::vector<PairSlot> slots;
      for (const auto& it : groups[g].second) slots.push_back(it.first);
      results[g] = option_a(*ctx, gk, plain[block_index.at(groups[g].first)], slots);
      if (levels_left > 0) ev.mod_switch_to_inplace(results[g], out_id);
    });
    const double option_a_s = secs_since(t2);

    std::ofstream map_f(out / "he_map.tsv", std::ios::trunc);
    map_f << "result\tslot\tpair_id\n";
    size_t result_bytes = 0;
    for (size_t k = 0; k < groups.size(); ++k) {
      const std::string name = "result_" + std::to_string(k);
      save_obj((out / (name + ".ct")).string(), results[k]);
      result_bytes += fs::file_size(out / (name + ".ct"));
      std::ofstream sf(out / (name + ".slots"), std::ios::trunc);
      for (const auto& it : groups[k].second) {
        sf << it.first.a_slot << "\n";
        map_f << k << "\t" << it.first.a_slot << "\t" << it.second << "\n";
      }
    }

    double block_sum = 0;
    for (double s : block_s) block_sum += s;
    const double block_mean = blocks.empty() ? 0 : block_sum / blocks.size();
    std::ofstream st(out / "server_stats.json", std::ios::trunc);
    st << "{\n  \"N\": " << bp.N << ", \"p\": " << bp.p << ", \"threads\": " << threads
       << ",\n  \"pairs\": " << job.pairs.size() << ", \"blocks\": " << blocks.size()
       << ", \"results\": " << groups.size() << ",\n  \"load_keys_s\": " << load_s
       << ",\n  \"transcipher_wall_s\": " << transcipher_wall_s
       << ",\n  \"transcipher_block_mean_s\": " << block_mean
       << ",\n  \"option_a_s\": " << option_a_s << ",\n  \"result_bytes\": " << result_bytes
       << ",\n  \"align_primes\": " << align_primes << ", \"levels_left\": " << levels_left
       << "\n}\n";
    std::cout << "server: " << job.pairs.size() << " uncertain pairs, " << blocks.size()
              << " Pasta blocks transciphered in " << transcipher_wall_s << " s (" << threads
              << " threads, " << block_mean << " s/block), " << groups.size()
              << " result ciphertexts (" << result_bytes / 1024 << " KiB) in " << option_a_s
              << " s\n";
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 1;
  }
  return 0;
}
