#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "packets/pkt.h"
#include "util/result.h"

namespace kestrel::desync {

// Protection layers requested for a fake packet (decoupled from the config
// model so the core layer stays independent of configs/).
struct FakeParams {
  std::uint8_t ttl{0};  // 0 = inherit the global default
  bool badsum{false};
  bool badseq{false};
  bool md5sig{false};
};

// A fake packet approved for emission. `layers` records the protection layers
// that make the server drop it; `seq`/`payload_len` feed the leak detector.
struct ApprovedFake {
  std::vector<std::uint8_t> bytes;
  std::uint32_t seq{0};
  std::size_t payload_len{0};
  std::uint8_t ttl{0};
  std::string layers;
};

// The single gate for fake packets. Every fake must carry at least one
// server-drop layer: a broken L4 checksum, an out-of-window sequence number or
// a TCP MD5 option. If a strategy requests none of them, a broken checksum is
// added automatically (TTL alone is never considered a guarantee).
[[nodiscard]] Result<ApprovedFake> make_fake(const pkt::PktView& original, const FakeParams& params,
                                             std::string_view sni, std::uint8_t default_ttl);

}  // namespace kestrel::desync
