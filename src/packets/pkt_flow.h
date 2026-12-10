#pragma once

#include <array>
#include <cstdint>
#include <string>

#include "packets/pkt.h"
#include "util/result.h"

namespace kestrel::pkt {

// Direction-independent flow key: one entry per connection.
struct FlowKey {
  IpVersion version{IpVersion::v4};
  std::array<std::uint8_t, 16> src{};
  std::array<std::uint8_t, 16> dst{};
  std::uint16_t sport{0};
  std::uint16_t dport{0};
  std::uint8_t protocol{0};

  bool operator==(const FlowKey& other) const = default;
};

// Builds the key from the packet as sent (src -> dst).
[[nodiscard]] Result<FlowKey> flow_key(const PktView& view);

[[nodiscard]] FlowKey reversed(const FlowKey& key);

[[nodiscard]] std::uint64_t flow_hash(const FlowKey& key);

// Human-readable form for logs, e.g. "1.2.3.4:51234 -> 5.6.7.8:443 tcp".
[[nodiscard]] std::string flow_text(const FlowKey& key);

}  // namespace kestrel::pkt
