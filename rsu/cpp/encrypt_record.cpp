// RSU client: turn one camera's capture stream into encrypted upload batches.
//
// Per record:  tag = HMAC(epoch_key(section, epoch(t)), plate)      (E5)
//              tau = round(t / q) mod p                             (D11a/b)
//              evidence = sealed_box(police_pk, plate|t|camera|class|photo)
// Per batch:   records of one fixed B-second grid slot, shuffled (E7);
//              Pasta-3 over all taus with nonce = camera_bit<<62 | slot (E3);
//              uploaded at the end of the slot, empty slots included (D11e).
//
// Writes DIR/batch_<slot>.txt (format in rsu/README.md) and DIR/rsu_stats.csv.
#include <sodium.h>
#include <sys/resource.h>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>

#include "cli.h"
#include "roadside.h"

using namespace roadside;
using Clock = std::chrono::steady_clock;

static double us_since(Clock::time_point t0) {
  return std::chrono::duration<double, std::micro>(Clock::now() - t0).count();
}

int main(int argc, char** argv) {
  Args a(argc, argv,
         "usage: encrypt_record --camera A|B --in camera_X.csv --keys DIR --out DIR\n"
         "         [--section S1] [--batch-s 60] [--q-s 0.1] [--epoch-s 86400] [--window-s 1800]\n");
  try {
    init_crypto();
    const std::string cam = a.str("camera");
    if (cam != "A" && cam != "B") a.fail("--camera must be A or B");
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

      // Camera capture (not timed): a photo of the configured size.
      std::vector<Bytes> photos;
      for (auto* r : in) {
        photos.emplace_back(r->photo_bytes);
        randombytes_buf(photos.back().data(), photos.back().size());
      }

      Batch b;
      b.section = section; b.camera = cam; b.slot = slot; b.batch_cs = batch_cs;
      b.upload_cs = (slot + 1) * batch_cs; b.q_cs = q_cs; b.p = p;
      b.nonce = batch_nonce(cam_bit, slot);
      b.recs.resize(in.size());

      auto t0 = Clock::now();
      size_t tag_bytes = 0;
      for (size_t k = 0; k < in.size(); ++k) {
        const std::string plate = normalize_plate(in[k]->plate);
        const int64_t e = floor_div(in[k]->t_cs, epoch_cs);
        Key32 tag = plate_tag(ek(e), plate);
        b.recs[k].tag_hex = to_hex(tag.data(), tag.size());
        b.recs[k].tag_prev_hex = "-";
        tag_bytes += kTagBytes;
        if (cam_bit == 1) {  // B may pair with an A record from the previous epoch
          const int64_t ep = floor_div(in[k]->t_cs - window_cs, epoch_cs);
          if (ep != e) {
            Key32 tp = plate_tag(ek(ep), plate);
            b.recs[k].tag_prev_hex = to_hex(tp.data(), tp.size());
            tag_bytes += kTagBytes;
          }
        }
      }
      const double tag_us = us_since(t0);

      t0 = Clock::now();
      std::vector<uint64_t> taus(in.size());
      for (size_t k = 0; k < in.size(); ++k) taus[k] = tau_from_cs(in[k]->t_cs, q_cs, p);
      b.ct = pasta_encrypt(keys.pasta, b.nonce, taus);
      const double pasta_us = us_since(t0);

      t0 = Clock::now();
      size_t ev_bytes = 0, photo_total = 0;
      std::vector<Bytes> sealed(in.size());
      for (size_t k = 0; k < in.size(); ++k) {
        Evidence ev{in[k]->plate, in[k]->t, cam, in[k]->vehicle_class, std::move(photos[k])};
        photo_total += ev.photo.size();
        sealed[k] = seal(evidence_serialize(ev), keys.police_pk);
        ev_bytes += sealed[k].size();
      }
      const double seal_us = us_since(t0);

      for (size_t k = 0; k < in.size(); ++k) b.recs[k].evidence_b64 = to_b64(sealed[k]);
      char name[64];
      std::snprintf(name, sizeof name, "batch_%08lld.txt", static_cast<long long>(slot));
      write_batch((out / name).string(), b);

      const size_t ct_bytes = (in.size() * word_bits + 7) / 8;
      stats << slot << ',' << in.size() << ',' << tag_us << ',' << pasta_us << ',' << seal_us << ','
            << ct_bytes << ',' << tag_bytes << ',' << ev_bytes << ',' << photo_total << '\n';
      tot_tag += tag_us; tot_pasta += pasta_us; tot_seal += seal_us;
      tot_ct += ct_bytes; tot_tagb += tag_bytes; tot_ev += ev_bytes; tot_photo += photo_total;
      ++n_batches;
    }

    struct rusage ru{};
    getrusage(RUSAGE_SELF, &ru);
    const double n = recs.empty() ? 1.0 : static_cast<double>(recs.size());
    std::cout << "camera " << cam << ": " << recs.size() << " records in " << n_batches
              << " batches (B = " << batch_cs / 100.0 << " s, p = " << p << ")\n"
              << "  per vehicle: tag " << tot_tag / n << " us, pasta " << tot_pasta / n
              << " us, seal " << tot_seal / n << " us\n"
              << "  per vehicle uplink: ct " << double(tot_ct) / n << " B, tags "
              << double(tot_tagb) / n << " B, evidence " << double(tot_ev) / n
              << " B (photo " << double(tot_photo) / n << " B)\n"
              << "  peak RSS " << ru.ru_maxrss << " KiB\n";
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 1;
  }
  return 0;
}
