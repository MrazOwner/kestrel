#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "desync/desync_params.h"
#include "packets/pkt.h"
#include "util/result.h"

namespace kestrel::desync {

// A built fake packet. `layers` records which server-drop layers were applied;
// `seq`/`payload_len` feed the shield and the leak detector.
struct ApprovedFake {
  std::vector<std::uint8_t> bytes;
  std::uint32_t seq{0};
  std::size_t payload_len{0};
  std::uint8_t ttl{0};
  std::string layers;
};

// Builds a fake packet (TLS ClientHello payload, chosen TTL, optional badseq /
// MD5 option / broken checksum). This is construction only; fake_guard is the
// gate that guarantees a server-drop layer exists.
[[nodiscard]] Result<ApprovedFake> build_fake(const pkt::PktView& original,
                                              const FakeParams& params, std::string_view sni,
                                              std::uint8_t default_ttl,
                                              std::span<const std::uint8_t> real_ch = {});

}  // namespace kestrel::desync
