#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <vector>

#include "packets/pkt.h"
#include "util/result.h"

namespace kestrel::pkt {

// Everything needed to build a replacement packet from scratch. This is the
// primitive the engine will use for DROP + RAW emission (fakes, split segments).
struct BuildSpec {
  IpVersion version{IpVersion::v4};
  std::array<std::uint8_t, 16> src{};
  std::array<std::uint8_t, 16> dst{};
  std::uint8_t ttl{64};
  std::uint16_t ip_id{0};
  bool dont_fragment{true};
  std::uint16_t sport{0};
  std::uint16_t dport{0};
  std::uint32_t seq{0};
  std::uint32_t ack{0};
  std::uint16_t flags{0x18};  // PSH|ACK
  std::uint16_t window{65535};
  std::uint16_t urgent{0};  // TCP urgent pointer (URG flag)
  std::span<const std::uint8_t> payload{};
  std::span<const std::uint8_t> tcp_options{};  // raw bytes, padded to 4
};

// Builds a complete IP + TCP packet with valid checksums.
[[nodiscard]] Result<std::vector<std::uint8_t>> build_tcp(const BuildSpec& spec);

// Builds a complete IP + UDP packet with valid checksums.
[[nodiscard]] Result<std::vector<std::uint8_t>> build_udp(const BuildSpec& spec);

}  // namespace kestrel::pkt
