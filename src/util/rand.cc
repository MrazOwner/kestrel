#include "util/rand.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>

namespace kestrel::rand {

namespace {

std::uint64_t& state() {
  static std::uint64_t seed = []() {
    // Non-cryptographic entropy is enough here: the goal is only to avoid
    // deterministic packet fields (a DPI fingerprint), not to be unguessable.
    const auto now = std::chrono::high_resolution_clock::now().time_since_epoch().count();
    const auto steady = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::uint64_t mixed = static_cast<std::uint64_t>(now) ^
                                (static_cast<std::uint64_t>(steady) << 21u) ^ 0x9E3779B97F4A7C15ULL;
    return mixed == 0 ? 0x9E3779B97F4A7C15ULL : mixed;
  }();
  return seed;
}

std::uint64_t next() {
  std::uint64_t& value = state();
  value ^= value << 13u;
  value ^= value >> 7u;
  value ^= value << 17u;
  return value;
}

}  // namespace

std::uint32_t u32() {
  return static_cast<std::uint32_t>(next());
}

std::uint16_t u16() {
  return static_cast<std::uint16_t>(next());
}

void fill(std::span<std::uint8_t> out) {
  std::size_t offset = 0;
  while (offset < out.size()) {
    const std::uint64_t value = next();
    for (unsigned byte = 0; byte < 8 && offset < out.size(); ++byte, ++offset) {
      out[offset] = static_cast<std::uint8_t>((value >> (byte * 8u)) & 0xFFu);
    }
  }
}

}  // namespace kestrel::rand
