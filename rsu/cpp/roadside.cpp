#include "roadside.h"

#include <sodium.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <stdexcept>

#include "pasta_3/plain/pasta_3_plain.h"

namespace fs = std::filesystem;

namespace roadside {

static void need(bool ok, const std::string& msg) {
  if (!ok) throw std::runtime_error(msg);
}

void init_crypto() { need(sodium_init() >= 0, "sodium_init failed"); }

// ---- plates, time, tags ---------------------------------------------------

std::string normalize_plate(const std::string& plate) {
  std::string out;
  for (unsigned char c : plate)
    if (std::isalnum(c)) out.push_back(static_cast<char>(std::toupper(c)));
  need(!out.empty(), "empty plate after normalisation: '" + plate + "'");
  return out;
}

int64_t parse_centiseconds(const std::string& t) {
  // Exact decimal parse: no float rounding on the timestamp path.
  need(!t.empty(), "empty timestamp");
  size_t i = 0;
  bool neg = false;
  if (t[0] == '-') { neg = true; i = 1; }
  int64_t whole = 0, frac = 0;
  int frac_digits = 0;
  bool seen_digit = false, dot = false;
  for (; i < t.size(); ++i) {
    char c = t[i];
    if (c == '.' && !dot) { dot = true; continue; }
    need(c >= '0' && c <= '9', "bad timestamp '" + t + "'");
    seen_digit = true;
    if (!dot) {
      whole = whole * 10 + (c - '0');
    } else if (frac_digits < 2) {
      frac = frac * 10 + (c - '0');
      ++frac_digits;
    } else {
      need(c == '0', "timestamp finer than 0.01 s: '" + t + "'");
    }
  }
  need(seen_digit, "bad timestamp '" + t + "'");
  while (frac_digits < 2) { frac *= 10; ++frac_digits; }
  int64_t cs = whole * 100 + frac;
  return neg ? -cs : cs;
}

int64_t floor_div(int64_t a, int64_t b) {
  need(b > 0, "floor_div by non-positive");
  int64_t q = a / b;
  if ((a % b) != 0 && (a < 0)) --q;
  return q;
}

uint64_t tau_from_cs(int64_t cs, int64_t q_cs, uint64_t p) {
  need(q_cs > 0 && p > 1, "bad q or p");
  int64_t units = floor_div(2 * cs + q_cs, 2 * q_cs);  // round half up
  int64_t r = units % static_cast<int64_t>(p);
  if (r < 0) r += static_cast<int64_t>(p);
  return static_cast<uint64_t>(r);
}

Key32 epoch_key(const Key32& section_key, int64_t epoch) {
  static const char label[] = "roadside-he/epoch-key/v1";
  Bytes msg(label, label + sizeof(label) - 1);
  uint64_t e = static_cast<uint64_t>(epoch);
  for (int s = 56; s >= 0; s -= 8) msg.push_back(static_cast<uint8_t>(e >> s));
  Key32 out;
  crypto_auth_hmacsha256(out.data(), msg.data(), msg.size(), section_key.data());
  return out;
}

Key32 plate_tag(const Key32& ek, const std::string& normalized_plate) {
  Key32 out;
  crypto_auth_hmacsha256(out.data(),
                         reinterpret_cast<const uint8_t*>(normalized_plate.data()),
                         normalized_plate.size(), ek.data());
  return out;
}

// ---- Pasta -------------------------------------------------------------------

uint64_t batch_nonce(int camera_bit, int64_t slot) {
  need(camera_bit == 0 || camera_bit == 1, "camera bit must be 0 or 1");
  need(slot >= 0 && slot < (int64_t(1) << 62), "slot out of nonce range");
  return (static_cast<uint64_t>(camera_bit) << 62) | static_cast<uint64_t>(slot);
}

static void check_key(const PastaKey& k) {
  need(k.words.size() == kPastaKeyWords, "Pasta key must have 256 words");
  for (uint64_t w : k.words) need(w < k.p, "Pasta key word >= p");
}

std::vector<uint64_t> pasta_encrypt(const PastaKey& k, uint64_t nonce,
                                    const std::vector<uint64_t>& m) {
  check_key(k);
  PASTA_3::Pasta pasta(k.words, k.p);
  std::vector<uint64_t> c(m.size());
  for (size_t b = 0; b * kPastaBlockWords < m.size(); ++b) {
    auto ks = pasta.keystream(nonce, b);
    for (size_t i = b * kPastaBlockWords; i < m.size() && i < (b + 1) * kPastaBlockWords; ++i) {
      need(m[i] < k.p, "plaintext word >= p");
      c[i] = (m[i] + ks[i - b * kPastaBlockWords]) % k.p;
    }
  }
  return c;
}

std::vector<uint64_t> pasta_decrypt(const PastaKey& k, uint64_t nonce,
                                    const std::vector<uint64_t>& c) {
  check_key(k);
  PASTA_3::Pasta pasta(k.words, k.p);
  std::vector<uint64_t> m(c.size());
  for (size_t b = 0; b * kPastaBlockWords < c.size(); ++b) {
    auto ks = pasta.keystream(nonce, b);
    for (size_t i = b * kPastaBlockWords; i < c.size() && i < (b + 1) * kPastaBlockWords; ++i)
      m[i] = (c[i] + k.p - ks[i - b * kPastaBlockWords]) % k.p;
  }
  return m;
}

unsigned bit_length(uint64_t x) {
  unsigned n = 0;
  while (x) { ++n; x >>= 1; }
  return n;
}

uint64_t random_field_element(uint64_t p) {
  need(p > 1, "bad modulus");
  const unsigned bits = bit_length(p - 1);
  const uint64_t mask = bits >= 64 ? ~0ULL : ((1ULL << bits) - 1);
  for (;;) {
    uint64_t x;
    randombytes_buf(&x, sizeof x);
    x &= mask;
    if (x < p) return x;  // rejection sampling: uniform in [0, p)
  }
}

// ---- encodings ---------------------------------------------------------------

std::string to_hex(const uint8_t* data, size_t n) {
  std::string out(2 * n + 1, '\0');
  sodium_bin2hex(out.data(), out.size(), data, n);
  out.pop_back();
  return out;
}

Bytes from_hex(const std::string& s) {
  Bytes out(s.size() / 2);
  size_t len = 0;
  need(sodium_hex2bin(out.data(), out.size(), s.data(), s.size(), nullptr, &len, nullptr) == 0 &&
           len == out.size() && s.size() % 2 == 0,
       "bad hex");
  return out;
}

std::string to_b64(const Bytes& b) {
  const int v = sodium_base64_VARIANT_ORIGINAL;
  std::string out(sodium_base64_ENCODED_LEN(b.size(), v), '\0');
  sodium_bin2base64(out.data(), out.size(), b.data(), b.size(), v);
  out.resize(out.size() - 1);  // drop NUL
  return out;
}

Bytes from_b64(const std::string& s) {
  Bytes out(s.size() / 4 * 3 + 3);
  size_t len = 0;
  need(sodium_base642bin(out.data(), out.size(), s.data(), s.size(), nullptr, &len, nullptr,
                         sodium_base64_VARIANT_ORIGINAL) == 0,
       "bad base64");
  out.resize(len);
  return out;
}

// ---- keys --------------------------------------------------------------------

static Key32 key32_from_hex(const std::string& s, const std::string& what) {
  Bytes b = from_hex(s);
  need(b.size() == 32, what + ": expected 32 bytes");
  Key32 k;
  std::copy(b.begin(), b.end(), k.begin());
  return k;
}

static std::string read_first_line(const fs::path& p) {
  std::ifstream f(p);
  need(f.good(), "cannot read " + p.string());
  std::string line;
  std::getline(f, line);
  while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
  return line;
}

static void write_text(const fs::path& p, const std::string& s, bool secret) {
  std::ofstream f(p, std::ios::trunc);
  need(f.good(), "cannot write " + p.string());
  f << s;
  f.close();
  if (secret)
    fs::permissions(p, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
}

void write_keys(const std::string& dir, const Keys& k) {
  fs::create_directories(dir);
  fs::path d(dir);
  write_text(d / "section.key", to_hex(k.section.data(), 32) + "\n", true);
  std::ostringstream ps;
  ps << "p " << k.pasta.p << "\n";
  for (size_t i = 0; i < k.pasta.words.size(); ++i)
    ps << k.pasta.words[i] << ((i % 16 == 15) ? "\n" : " ");
  write_text(d / "pasta.key", ps.str(), true);
  write_text(d / "police.pk", to_hex(k.police_pk.data(), 32) + "\n", false);
  if (k.has_sk) write_text(d / "police.sk", to_hex(k.police_sk.data(), 32) + "\n", true);
}

Keys load_keys(const std::string& dir, bool need_police_sk) {
  fs::path d(dir);
  Keys k;
  k.section = key32_from_hex(read_first_line(d / "section.key"), "section.key");
  std::ifstream pf(d / "pasta.key");
  need(pf.good(), "cannot read pasta.key");
  std::string tag;
  pf >> tag >> k.pasta.p;
  need(tag == "p" && k.pasta.p > 1, "pasta.key: bad header");
  uint64_t w;
  while (pf >> w) k.pasta.words.push_back(w);
  check_key(k.pasta);
  k.police_pk = key32_from_hex(read_first_line(d / "police.pk"), "police.pk");
  if (need_police_sk) {
    k.police_sk = key32_from_hex(read_first_line(d / "police.sk"), "police.sk");
    k.has_sk = true;
  }
  return k;
}

// ---- evidence ----------------------------------------------------------------

static const char kEvidenceMagic[] = "roadside-he evidence v1";

Bytes evidence_serialize(const Evidence& e) {
  std::ostringstream h;
  h << kEvidenceMagic << "\nplate=" << e.plate << "\nt=" << e.t << "\ncamera=" << e.camera
    << "\nclass=" << e.vehicle_class << "\nphoto_bytes=" << e.photo.size() << "\n\n";
  std::string hs = h.str();
  Bytes out(hs.begin(), hs.end());
  out.insert(out.end(), e.photo.begin(), e.photo.end());
  return out;
}

Evidence evidence_parse(const Bytes& b) {
  const std::string sep = "\n\n";
  auto it = std::search(b.begin(), b.end(), sep.begin(), sep.end());
  need(it != b.end(), "evidence: no header terminator");
  std::string header(b.begin(), it);
  std::istringstream hs(header);
  std::string line;
  std::getline(hs, line);
  need(line == kEvidenceMagic, "evidence: bad magic");
  std::map<std::string, std::string> kv;
  while (std::getline(hs, line)) {
    auto eq = line.find('=');
    need(eq != std::string::npos, "evidence: bad header line");
    kv[line.substr(0, eq)] = line.substr(eq + 1);
  }
  Evidence e;
  e.plate = kv.at("plate");
  e.t = kv.at("t");
  e.camera = kv.at("camera");
  e.vehicle_class = kv.at("class");
  e.photo.assign(it + 2, b.end());
  need(e.photo.size() == std::stoull(kv.at("photo_bytes")), "evidence: photo length mismatch");
  return e;
}

Bytes seal(const Bytes& plain, const Key32& pk) {
  Bytes out(plain.size() + crypto_box_SEALBYTES);
  need(crypto_box_seal(out.data(), plain.data(), plain.size(), pk.data()) == 0, "seal failed");
  return out;
}

Bytes unseal(const Bytes& sealed, const Key32& pk, const Key32& sk) {
  need(sealed.size() >= crypto_box_SEALBYTES, "sealed box too short");
  Bytes out(sealed.size() - crypto_box_SEALBYTES);
  need(crypto_box_seal_open(out.data(), sealed.data(), sealed.size(), pk.data(), sk.data()) == 0,
       "sealed box failed to open (wrong key or tampered)");
  return out;
}

// ---- capture CSV ---------------------------------------------------------------

static std::vector<std::string> split_csv_line(std::string line) {
  if (!line.empty() && line.back() == '\r') line.pop_back();
  std::vector<std::string> out;
  std::string cur;
  for (char c : line) {
    need(c != '"', "quoted CSV fields are not supported");
    if (c == ',') { out.push_back(cur); cur.clear(); } else { cur.push_back(c); }
  }
  out.push_back(cur);
  return out;
}

std::vector<CaptureRecord> read_capture_csv(const std::string& path) {
  std::ifstream f(path);
  need(f.good(), "cannot read " + path);
  std::string line;
  need(static_cast<bool>(std::getline(f, line)), "empty CSV " + path);
  auto hdr = split_csv_line(line);
  std::map<std::string, size_t> col;
  for (size_t i = 0; i < hdr.size(); ++i) col[hdr[i]] = i;
  for (const char* c : {"vehicle_id", "plate", "vehicle_class", "t", "photo_bytes"})
    need(col.count(c), std::string("capture CSV missing column ") + c);
  std::vector<CaptureRecord> out;
  while (std::getline(f, line)) {
    if (line.empty() || line == "\r") continue;
    auto v = split_csv_line(line);
    need(v.size() == hdr.size(), "CSV row has wrong number of fields");
    CaptureRecord r;
    r.vehicle_id = v[col["vehicle_id"]];
    r.plate = v[col["plate"]];
    r.vehicle_class = v[col["vehicle_class"]];
    r.t = v[col["t"]];
    r.t_cs = parse_centiseconds(r.t);
    r.photo_bytes = std::stoull(v[col["photo_bytes"]]);
    need(out.empty() || out.back().t_cs <= r.t_cs, "capture CSV not sorted by t");
    out.push_back(std::move(r));
  }
  return out;
}

// ---- batch files ---------------------------------------------------------------

static const char kBatchMagic[] = "roadside-he-batch v1";

void write_batch_header(std::ostream& f, const Batch& b) {
  f << kBatchMagic << "\n"
    << "section " << b.section << "\n"
    << "camera " << b.camera << "\n"
    << "slot " << b.slot << "\n"
    << "batch_cs " << b.batch_cs << "\n"
    << "upload_cs " << b.upload_cs << "\n"
    << "q_cs " << b.q_cs << "\n"
    << "p " << b.p << "\n"
    << "nonce " << b.nonce << "\n"
    << "n " << b.ct.size() << "\n"
    << "ct";
  for (uint64_t w : b.ct) f << ' ' << w;
  f << "\n";
}

void write_batch_record(std::ostream& f, const BatchRecord& r) {
  f << "rec " << r.tag_hex << ' ' << r.tag_prev_hex << ' ' << r.evidence_b64 << "\n";
}

void write_batch(const std::string& path, const Batch& b) {
  need(b.ct.size() == b.recs.size(), "batch: ct/record count mismatch");
  std::ofstream f(path, std::ios::trunc);
  need(f.good(), "cannot write " + path);
  write_batch_header(f, b);
  for (const auto& r : b.recs) write_batch_record(f, r);
  need(f.good(), "write failed: " + path);
}

Batch read_batch(const std::string& path, bool with_records) {
  std::ifstream f(path);
  need(f.good(), "cannot read " + path);
  std::string line;
  std::getline(f, line);
  need(line == kBatchMagic, "batch: bad magic in " + path);
  Batch b;
  size_t n = 0;
  auto field = [&](const char* name) {
    need(static_cast<bool>(std::getline(f, line)), std::string("batch: missing ") + name);
    std::istringstream ls(line);
    std::string key, val;
    ls >> key >> val;
    need(key == name, std::string("batch: expected ") + name + ", got " + key);
    return val;
  };
  b.section = field("section");
  b.camera = field("camera");
  b.slot = std::stoll(field("slot"));
  b.batch_cs = std::stoll(field("batch_cs"));
  b.upload_cs = std::stoll(field("upload_cs"));
  b.q_cs = std::stoll(field("q_cs"));
  b.p = std::stoull(field("p"));
  b.nonce = std::stoull(field("nonce"));
  n = std::stoull(field("n"));
  need(static_cast<bool>(std::getline(f, line)), "batch: missing ct");
  std::istringstream cs(line);
  std::string key;
  cs >> key;
  need(key == "ct", "batch: expected ct");
  uint64_t w;
  while (cs >> w) b.ct.push_back(w);
  size_t n_recs = 0;
  while (std::getline(f, line)) {
    if (line.empty()) continue;
    if (!with_records) {
      need(line.rfind("rec ", 0) == 0, "batch: bad rec line");
      ++n_recs;
      continue;
    }
    std::istringstream rs(line);
    BatchRecord r;
    rs >> key >> r.tag_hex >> r.tag_prev_hex >> r.evidence_b64;
    need(key == "rec" && !r.evidence_b64.empty(), "batch: bad rec line");
    b.recs.push_back(std::move(r));
    ++n_recs;
  }
  need(b.ct.size() == n && n_recs == n, "batch: count mismatch in " + path);
  return b;
}

}  // namespace roadside
