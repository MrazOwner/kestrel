#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "util/result.h"

namespace kestrel::pkt {

inline constexpr std::size_t k_ipv4_min_header = 20;

struct Ipv4Info {
  std::size_t header_len{0};
  std::size_t total_length{0};
  std::uint8_t protocol{0};
  std::uint8_t ttl{0};
  std::uint16_t id{0};
  bool more_fragments{false};
  std::uint16_t fragment_offset{0};  // bytes, already scaled from the 8-byte units

  [[nodiscard]] bool fragmented() const {
    return more_fragments || fragment_offset != 0;
  }
};

// Validates the IPv4 header and returns its layout. Rejects malformed headers
// and total lengths that exceed the buffer.
[[nodiscard]] Result<Ipv4Info> ipv4_parse(std::span<const std::uint8_t> packet);

[[nodiscard]] std::uint16_t ipv4_header_checksum(std::span<const std::uint8_t> header);

// True only when the header checksum is final. At postrouting it may still be
// incomplete (CHECKSUM_PARTIAL), so this is a diagnostic, not a parse gate.
[[nodiscard]] bool ipv4_header_checksum_valid(std::span<const std::uint8_t> header);

// In-place field updates. ipv4_set_ttl/set_id recompute the header checksum.
void ipv4_set_ttl(std::span<std::uint8_t> packet, std::uint8_t ttl);
void ipv4_set_total_length(std::span<std::uint8_t> packet, std::uint16_t length);
void ipv4_set_id(std::span<std::uint8_t> packet, std::uint16_t id);

[[nodiscard]] std::span<const std::uint8_t> ipv4_src(std::span<const std::uint8_t> packet);
[[nodiscard]] std::span<const std::uint8_t> ipv4_dst(std::span<const std::uint8_t> packet);

}  // namespace kestrel::pkt
