// Test harness, NOT a protocol party: it holds every key and checks that the
// RSU output is correct and complete against the camera's capture CSV.
//
// With --pair-with it also does, in plaintext, what the server will do under
// HE: join A and B records by tag and compute delta = tau_B - tau_A mod p, and
// checks delta against the travel time from the evidence.
#include <algorithm>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>

#include "cli.h"
#include "roadside.h"

using namespace roadside;
namespace fs = std::filesystem;

struct Opened {
  std::string plate_norm, tag, tag_prev;
  int64_t t_cs;
  uint64_t tau;
};

static std::vector<Batch> load_dir(const std::string& dir) {
  std::vector<std::string> paths;
  for (auto& e : fs::directory_iterator(dir))
    if (e.path().filename().string().rfind("batch_", 0) == 0) paths.push_back(e.path().string());
  std::sort(paths.begin(), paths.end());
  std::vector<Batch> out;
  for (auto& p : paths) out.push_back(read_batch(p));
  return out;
}

static void need(bool ok, const std::string& msg) {
  if (!ok) throw std::runtime_error("FAIL: " + msg);
}

// Decrypt + check one camera's batches; returns opened records.
static std::vector<Opened> check_camera(const std::vector<Batch>& batches, const Keys& keys,
                                        const std::string& cam, int64_t epoch_cs,
                                        int64_t window_cs,
                                        const std::vector<CaptureRecord>* truth) {
  const int cam_bit = cam == "A" ? 0 : 1;
  std::set<uint64_t> nonces;
  std::map<std::string, const CaptureRecord*> by_plate;
  if (truth)
    for (auto& r : *truth) need(by_plate.emplace(r.plate, &r).second, "duplicate plate " + r.plate);
  std::set<std::string> seen;
  std::vector<Opened> out;
  int64_t prev_slot = -1;

  for (const auto& b : batches) {
    need(b.camera == cam, "batch camera " + b.camera + " != " + cam);
    need(b.p == keys.pasta.p, "batch p differs from key");
    need(b.nonce == batch_nonce(cam_bit, b.slot), "nonce does not match slot");
    need(nonces.insert(b.nonce).second, "nonce reused");
    need(b.upload_cs == (b.slot + 1) * b.batch_cs, "upload time is not the slot end");
    need(prev_slot < 0 || b.slot == prev_slot + 1, "missing batch (slots must be contiguous)");
    prev_slot = b.slot;
    const auto taus = pasta_decrypt(keys.pasta, b.nonce, b.ct);
    for (size_t k = 0; k < b.recs.size(); ++k) {
      const auto& r = b.recs[k];
      Evidence ev = evidence_parse(unseal(from_b64(r.evidence_b64), keys.police_pk, keys.police_sk));
      need(ev.camera == cam, "evidence camera mismatch");
      Opened o;
      o.plate_norm = normalize_plate(ev.plate);
      o.t_cs = parse_centiseconds(ev.t);
      o.tau = taus[k];
      o.tag = r.tag_hex;
      o.tag_prev = r.tag_prev_hex;
      need(floor_div(o.t_cs, b.batch_cs) == b.slot, "record in wrong slot");
      need(o.tau == tau_from_cs(o.t_cs, b.q_cs, b.p), "Pasta word != tau(t) for " + ev.plate);
      const int64_t e = floor_div(o.t_cs, epoch_cs);
      Key32 tag = plate_tag(epoch_key(keys.section, e), o.plate_norm);
      need(r.tag_hex == to_hex(tag.data(), 32), "tag mismatch for " + ev.plate);
      const int64_t ep = floor_div(o.t_cs - window_cs, epoch_cs);
      if (cam_bit == 1 && ep != e) {
        Key32 tp = plate_tag(epoch_key(keys.section, ep), o.plate_norm);
        need(r.tag_prev_hex == to_hex(tp.data(), 32), "tag_prev mismatch for " + ev.plate);
      } else {
        need(r.tag_prev_hex == "-", "unexpected tag_prev for " + ev.plate);
      }
      if (truth) {
        auto it = by_plate.find(ev.plate);
        need(it != by_plate.end(), "evidence for unknown plate " + ev.plate);
        need(it->second->t == ev.t, "time mismatch for " + ev.plate);
        need(it->second->vehicle_class == ev.vehicle_class, "class mismatch for " + ev.plate);
        need(it->second->photo_bytes == ev.photo.size(), "photo size mismatch for " + ev.plate);
        need(seen.insert(ev.plate).second, "plate uploaded twice: " + ev.plate);
      }
      out.push_back(o);
    }
  }
  if (truth) need(seen.size() == truth->size(), "some captured records were not uploaded");
  return out;
}

int main(int argc, char** argv) {
  Args a(argc, argv,
         "usage: verify_batches --keys DIR --camera A|B --batches DIR [--in camera_X.csv]\n"
         "         [--pair-with DIR_OF_OTHER_CAMERA] [--epoch-s 86400] [--window-s 1800]\n");
  try {
    init_crypto();
    const Keys keys = load_keys(a.str("keys"), true);
    const std::string cam = a.str("camera");
    if (cam != "A" && cam != "B") a.fail("--camera must be A or B");
    const int64_t epoch_cs = seconds_to_cs(a.num("epoch-s", 86400));
    const int64_t window_cs = seconds_to_cs(a.num("window-s", 1800));

    std::vector<CaptureRecord> truth;
    const std::string in = a.str("in", "");
    if (!in.empty()) truth = read_capture_csv(in);
    const auto batches = load_dir(a.str("batches"));
    const auto mine = check_camera(batches, keys, cam, epoch_cs, window_cs, in.empty() ? nullptr : &truth);
    std::cout << "camera " << cam << ": OK, " << mine.size() << " records in " << batches.size()
              << " batches\n";

    const std::string other_dir = a.str("pair-with", "");
    if (!other_dir.empty()) {
      const std::string ocam = cam == "A" ? "B" : "A";
      const auto other = check_camera(load_dir(other_dir), keys, ocam, epoch_cs, window_cs, nullptr);
      const auto& A = cam == "A" ? mine : other;
      const auto& B = cam == "A" ? other : mine;
      std::map<std::string, const Opened*> a_by_tag;
      for (auto& o : A) need(a_by_tag.emplace(o.tag, &o).second, "duplicate A tag");
      const uint64_t p = keys.pasta.p;
      const int64_t q_cs = batches.empty() ? 10 : batches.front().q_cs;
      size_t pairs = 0;
      int64_t max_delta = 0;
      for (auto& o : B) {
        auto it = a_by_tag.find(o.tag);
        if (it == a_by_tag.end() && o.tag_prev != "-") it = a_by_tag.find(o.tag_prev);
        if (it == a_by_tag.end()) continue;
        const Opened& x = *it->second;
        need(x.plate_norm == o.plate_norm, "tag join matched different plates");
        const uint64_t delta = (o.tau + p - x.tau) % p;  // what the server gets under HE
        const int64_t expect = tau_from_cs(o.t_cs, q_cs, ~0ULL >> 1) - tau_from_cs(x.t_cs, q_cs, ~0ULL >> 1);
        need(expect >= 0 && static_cast<uint64_t>(expect) < p, "travel time outside p*q window");
        need(delta == static_cast<uint64_t>(expect), "delta mod p != quantised travel time");
        max_delta = std::max<int64_t>(max_delta, expect);
        ++pairs;
      }
      std::cout << "pairing: OK, " << pairs << " A/B pairs joined by tag; delta = tau_B - tau_A mod p "
                << "matches the travel time for all (max " << max_delta * q_cs / 100.0 << " s)\n";
    }
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    return 1;
  }
  return 0;
}
