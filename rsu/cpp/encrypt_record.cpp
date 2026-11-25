// RSU client: turn one camera's capture stream into upload batches.
//
// --mode hhe (default, the privacy-preserving design):
//   Per record:  tag = HMAC(epoch_key(section, epoch(t)), plate)      (E2)
//                tau = round(t / q) mod p                             (D11a/b)
//                evidence = sealed_box(police_pk, plate|t|camera|class|photo)
//   Per batch:   records of one fixed B-second grid slot, shuffled (E6);
//                Pasta-3 over all taus with nonce = camera_bit<<62 | slot (E3);
//                uploaded at the end of the slot, empty slots included (E5).
// --mode plain (no-privacy baseline, PROJECT_REFERENCE §8.1 config 1):
//   the same batches carrying plate, time, class and photo in the clear.
//
// Evidence is generated, sealed and written one record at a time, so peak
// memory is about one photo regardless of traffic (E12).
//
// Writes DIR/batch_<slot>.txt (format: rsu/README.md), DIR/rsu_stats.csv and,
// with --json PATH, a machine-readable summary for experiments/run_rsu_bench.py.
#include <malloc.h>
#include <sodium.h>
#include <sys/resource.h>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>

#include "cli.h"
#include "roadside.h"

using namespace roadside;
using Clock = std::chrono::steady_clock;

static double us_since(Clock::time_point t0) {
  return std::chrono::duration<double, std::micro>(Clock::now() - t0).count();
}

static double tv_s(const timeval& t) { return t.tv_sec + t.tv_usec / 1e6; }

int main(int argc, char** argv) {
  const auto wall0 = Clock::now();
#ifdef __GLIBC__
  // Keep 100-200 KiB photo/evidence buffers on the heap instead of a fresh
  // mmap per car: a camera reuses frame buffers, and the default threshold
  // (128 KiB) made the laptop kernel zero-fill pages for every vehicle.
  mallopt(M_MMAP_THRESHOLD, 8 << 20);
  mallopt(M_TRIM_THRESHOLD, 16 << 20);
#endif
  Args a(argc, argv,
         "usage: encrypt_record --camera A|B --in camera_X.csv --keys DIR --out DIR\n"
         "         [--mode hhe|plain] [--write 1|0] [--json PATH] [--section S1]\n"
         "         [--batch-s 60] [--q-s 0.1] [--epoch-s 86400] [--window-s 1800]\n"
         "  --write 0 skips writing batch files (pure on-device compute; for benchmarks)\n");
  try {
    init_crypto();
    const std::string cam = a.str("camera");
    if (cam != "A" && cam != "B") a.fail("--camera must be A or B");
    const std::string mode = a.str("mode", "hhe");
    if (mode != "hhe" && mode != "plain") a.fail("--mode must be hhe or plain");
    const bool hhe = mode == "hhe";
    const bool write = a.str("write", "1") != "0";
    const int cam_bit = cam == "A" ? 0 : 1;
    const int64_t batch_cs = seconds_to_cs(a.num("batch-s", 60));
    const int64_t q_cs = seconds_to_cs(a.num("q-s", 0.1));
    const int64_t epoch_cs = seconds_to_cs(a.num("epoch-s", 86400));
    const int64_t window_cs = seconds_to_cs(a.num("window-s", 1800));
    if (batch_cs <= 0 || q_cs <= 0 || window_cs <= 0) a.fail("durations must be > 0");
    if (window_cs >= epoch_cs) a.fail("--window-s must be shorter than --epoch-s");
    const std::string section = a.str("section", "S1");

    const Keys keys = load_keys(a.str("keys"), false);
    const auto recs = read_capture_csv(a.str("in"));
    const std::filesystem::path out(a.str("out"));
    std::filesystem::create_directories(out);

    const uint64_t p = keys.pasta.p;
    const unsigned word_bits = bit_length(p - 1);
    std::map<int64_t, Key32> epoch_keys;
    auto ek = [&](int64_t e) -> const Key32& {
      auto it = epoch_keys.find(e);
      if (it == epoch_keys.end()) it = epoch_keys.emplace(e, epoch_key(keys.section, e)).first;
      return it->second;
    };

    std::ofstream stats(out / "rsu_stats.csv", std::ios::trunc);
    stats << "slot,n_records,tag_us,pasta_us,seal_us,ct_bytes,tag_bytes,evidence_bytes,photo_bytes\n";

    double tot_tag = 0, tot_pasta = 0, tot_seal = 0;
    size_t tot_ct = 0, tot_tagb = 0, tot_ev = 0, tot_photo = 0, n_batches = 0;

    size_t i = 0;
    const int64_t first = recs.empty() ? 0 : floor_div(recs.front().t_cs, batch_cs);
    const int64_t last = recs.empty() ? -1 : floor_div(recs.back().t_cs, batch_cs);
    for (int64_t slot = first; slot <= last; ++slot) {
      std::vector<const CaptureRecord*> in;
      while (i < recs.size() && floor_div(recs[i].t_cs, batch_cs) == slot) in.push_back(&recs[i++]);
      // Shuffle so slot order inside the upload does not reveal arrival order.
      for (size_t k = in.size(); k > 1; --k) std::swap(in[k - 1], in[randombytes_uniform(k)]);

      char name[64];
      std::snprintf(name, sizeof name, "batch_%08lld.txt", static_cast<long long>(slot));
      std::ofstream f;
      if (write) f.open(out / name, std::ios::trunc);

      double tag_us = 0, pasta_us = 0, seal_us = 0;
      size_t tag_bytes = 0, ev_bytes = 0, photo_total = 0;
      Batch b;
      b.section = section; b.camera = cam; b.slot = slot; b.batch_cs = batch_cs;
      b.upload_cs = (slot + 1) * batch_cs; b.q_cs = q_cs; b.p = p;
      b.nonce = batch_nonce(cam_bit, slot);
      std::vector<BatchRecord> meta(in.size());

      if (hhe) {
        auto t0 = Clock::now();
        for (size_t k = 0; k < in.size(); ++k) {
          const std::string plate = normalize_plate(in[k]->plate);
          const int64_t e = floor_div(in[k]->t_cs, epoch_cs);
          Key32 tag = plate_tag(ek(e), plate);
          meta[k].tag_hex = to_hex(tag.data(), tag.size());
          meta[k].tag_prev_hex = "-";
          tag_bytes += kTagBytes;
          if (cam_bit == 1) {  // B may pair with an A record from the previous epoch
            const int64_t ep = floor_div(in[k]->t_cs - window_cs, epoch_cs);
            if (ep != e) {
              Key32 tp = plate_tag(ek(ep), plate);
              meta[k].tag_prev_hex = to_hex(tp.data(), tp.size());
              tag_bytes += kTagBytes;
            }
          }
        }
        tag_us = us_since(t0);

        t0 = Clock::now();
        std::vector<uint64_t> taus(in.size());
        for (size_t k = 0; k < in.size(); ++k) taus[k] = tau_from_cs(in[k]->t_cs, q_cs, p);
        b.ct = pasta_encrypt(keys.pasta, b.nonce, taus);
        pasta_us = us_since(t0);
        if (write) write_batch_header(f, b);
      } else if (write) {
        f << "roadside-plain-batch v1\ncamera " << cam << "\nslot " << slot << "\nn " << in.size()
          << "\n";
      }

      // Evidence, one record at a time: capture (untimed) -> seal (timed) -> send.
      for (size_t k = 0; k < in.size(); ++k) {
        Bytes photo(in[k]->photo_bytes);
        randombytes_buf(photo.data(), photo.size());  // stands in for the camera's JPEG
        photo_total += photo.size();
        if (hhe) {
          auto t0 = Clock::now();
          Evidence ev{in[k]->plate, in[k]->t, cam, in[k]->vehicle_class, std::move(photo)};
          Bytes sealed = seal(evidence_serialize(ev), keys.police_pk);
          seal_us += us_since(t0);
          ev_bytes += sealed.size();
          if (write) {
            meta[k].evidence_b64 = to_b64(sealed);
            write_batch_record(f, meta[k]);
            meta[k].evidence_b64.clear();
          }
        } else {
          // Plain record on the wire: plate + 8-byte time + 1-byte class + photo.
          ev_bytes += in[k]->plate.size() + 8 + 1 + photo.size();
          if (write)
            f << "rec " << in[k]->plate << ' ' << in[k]->t << ' ' << in[k]->vehicle_class << ' '
              << to_b64(photo) << "\n";
        }
      }
      if (write && !f.good()) throw std::runtime_error(std::string("write failed: ") + name);

      const size_t ct_bytes = hhe ? (in.size() * word_bits + 7) / 8 : 0;
      stats << slot << ',' << in.size() << ',' << tag_us << ',' << pasta_us << ',' << seal_us << ','
            << ct_bytes << ',' << tag_bytes << ',' << ev_bytes << ',' << photo_total << '\n';
      tot_tag += tag_us; tot_pasta += pasta_us; tot_seal += seal_us;
      tot_ct += ct_bytes; tot_tagb += tag_bytes; tot_ev += ev_bytes; tot_photo += photo_total;
      ++n_batches;
    }

    struct rusage ru{};
    getrusage(RUSAGE_SELF, &ru);
    const double wall_s = us_since(wall0) / 1e6;
    const double n = recs.empty() ? 1.0 : static_cast<double>(recs.size());
    std::cout << "camera " << cam << " [" << mode << "]: " << recs.size() << " records in "
              << n_batches << " batches (B = " << batch_cs / 100.0 << " s, p = " << p << ")\n"
              << "  per vehicle: tag " << tot_tag / n << " us, pasta " << tot_pasta / n
              << " us, seal " << tot_seal / n << " us\n"
              << "  per vehicle uplink: ct " << double(tot_ct) / n << " B, tags "
              << double(tot_tagb) / n << " B, evidence " << double(tot_ev) / n
              << " B (photo " << double(tot_photo) / n << " B)\n"
              << "  wall " << wall_s << " s, cpu " << tv_s(ru.ru_utime) + tv_s(ru.ru_stime)
              << " s, peak RSS " << peak_rss_kib() << " KiB\n";

    const std::string json = a.str("json", "");
    if (!json.empty()) {
      std::ofstream j(json, std::ios::trunc);
      j << "{\"camera\":\"" << cam << "\",\"mode\":\"" << mode << "\",\"write\":" << write
        << ",\"n_records\":" << recs.size() << ",\"n_batches\":" << n_batches
        << ",\"batch_s\":" << batch_cs / 100.0 << ",\"p\":" << p
        << ",\"tag_us\":" << tot_tag << ",\"pasta_us\":" << tot_pasta << ",\"seal_us\":" << tot_seal
        << ",\"ct_bytes\":" << tot_ct << ",\"tag_bytes\":" << tot_tagb
        << ",\"evidence_bytes\":" << tot_ev << ",\"photo_bytes\":" << tot_photo
        << ",\"wall_s\":" << wall_s << ",\"cpu_user_s\":" << tv_s(ru.ru_utime)
        << ",\"cpu_sys_s\":" << tv_s(ru.ru_stime) << ",\"peak_rss_kib\":" << peak_rss_kib() << "}\n";
    }
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 1;
  }
  return 0;
}
