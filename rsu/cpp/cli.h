// Tiny "--name value" argument parser shared by the RSU tools.
#pragma once

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <string>

namespace roadside {

class Args {
 public:
  Args(int argc, char** argv, const std::string& usage) : usage_(usage) {
    for (int i = 1; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "-h" || a == "--help") { std::cout << usage_; std::exit(0); }
      if (a.rfind("--", 0) != 0 || i + 1 >= argc) fail("bad argument: " + a);
      kv_[a.substr(2)] = argv[++i];
    }
  }
  std::string str(const std::string& k, const char* def = nullptr) const {
    auto it = kv_.find(k);
    if (it != kv_.end()) return it->second;
    if (!def) fail("missing --" + k);
    return def;
  }
  double num(const std::string& k, double def) const {
    auto it = kv_.find(k);
    return it == kv_.end() ? def : std::stod(it->second);
  }
  [[noreturn]] void fail(const std::string& msg) const {
    std::cerr << "error: " << msg << "\n\n" << usage_;
    std::exit(2);
  }

 private:
  std::string usage_;
  std::map<std::string, std::string> kv_;
};

inline int64_t seconds_to_cs(double s) { return static_cast<int64_t>(s * 100.0 + 0.5); }

// Peak resident memory of *this program* in KiB. getrusage's ru_maxrss
// survives exec, so under a launcher (systemd-run, time) it reports the
// launcher's peak; VmHWM is reset by exec and is the right number here.
inline long peak_rss_kib() {
  std::ifstream f("/proc/self/status");
  std::string line;
  while (std::getline(f, line))
    if (line.rfind("VmHWM:", 0) == 0) return std::stol(line.substr(6));
  return -1;
}

}  // namespace roadside
