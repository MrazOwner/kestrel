#pragma once

#include <cstdint>

namespace kestrel::desync {

// Protection layers requested for a fake packet (decoupled from the config
// model so the core layer stays independent of configs/).
struct FakeParams {
  std::uint8_t ttl{0};  // 0 = inherit the global default
  bool badsum{false};
  bool badseq{false};
  bool md5sig{false};
};

}  // namespace kestrel::desync
