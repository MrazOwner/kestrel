#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "util/result.h"

namespace kestrel::pkt {

inline constexpr std::size_t k_ipv6_header = 40;
inline constexpr unsigned k_max_ext_headers = 8;

struct Ipv6Info {
  std::size_t l4_offset{0};
  std::uint8_t next_header{0};  // protocol of the payload (after extension chain)
  std::uint8_t hop_limit{0};
  std::uint16_t payload_length{0};
  bool fragmented{false};
  bool first_fragment{true};
  bool has_l4{true};  // false for non-first fragments
};

// Validates the IPv6 header, walks the extension header chain (bounded) and
// locates the L4 header.
[[nodiscard]] Result<Ipv6Info> ipv6_parse(std::span<const std::uint8_t> packet);

void ipv6_set_hop_limit(std::span<std::uint8_t> packet, std::uint8_t hop_limit);
void ipv6_set_payload_length(std::span<std::uint8_t> packet, std::uint16_t length);

[[nodiscard]] std::span<const std::uint8_t> ipv6_src(std::span<const std::uint8_t> packet);
[[nodiscard]] std::span<const std::uint8_t> ipv6_dst(std::span<const std::uint8_t> packet);

}  // namespace kestrel::pkt
