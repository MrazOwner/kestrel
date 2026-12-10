#include "desync/desync_ttl.h"

#include <cstdint>

namespace kestrel::desync {

std::uint8_t resolve_fake_ttl(std::uint8_t requested, std::uint8_t fallback) {
  std::uint8_t ttl = requested == 0 ? fallback : requested;
  if (ttl == 0) {
    ttl = 8;
  }
  if (ttl > 32) {
    ttl = 32;
  }
  return ttl;
}

}  // namespace kestrel::desync
