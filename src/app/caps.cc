#include "app/caps.h"

#include <cstdint>
#include <fstream>
#include <string>
#include <string_view>

namespace kestrel::app {

namespace {

constexpr std::string_view k_cap_eff_prefix = "CapEff:";

}  // namespace

std::uint64_t effective_capabilities() {
  std::ifstream status("/proc/self/status");
  if (!status.is_open()) {
    return 0;
  }
  std::string line;
  while (std::getline(status, line)) {
    if (line.rfind(k_cap_eff_prefix, 0) != 0) {
      continue;
    }
    const std::string value = line.substr(k_cap_eff_prefix.size());
    std::uint64_t capabilities = 0;
    for (const char symbol : value) {
      unsigned digit = 0;
      if (symbol >= '0' && symbol <= '9') {
        digit = static_cast<unsigned>(symbol - '0');
      } else if (symbol >= 'a' && symbol <= 'f') {
        digit = static_cast<unsigned>(symbol - 'a') + 10;
      } else if (symbol >= 'A' && symbol <= 'F') {
        digit = static_cast<unsigned>(symbol - 'A') + 10;
      } else {
        continue;
      }
      capabilities = (capabilities << 4u) | digit;
    }
    return capabilities;
  }
  return 0;
}

bool has_capability(std::uint64_t capabilities, unsigned bit) {
  return ((capabilities >> bit) & 1ULL) != 0;
}

bool has_net_admin() {
  return has_capability(effective_capabilities(), k_cap_net_admin);
}

bool has_net_raw() {
  return has_capability(effective_capabilities(), k_cap_net_raw);
}

bool has_required_capabilities() {
  return has_net_admin() && has_net_raw();
}

}  // namespace kestrel::app
