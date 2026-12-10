#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "util/result.h"

namespace kestrel::pkt {

enum class IpVersion : std::uint8_t { v4 = 4, v6 = 6 };
enum class L4Proto : std::uint8_t { tcp = 6, udp = 17, other = 0 };

inline constexpr std::size_t k_no_offset = static_cast<std::size_t>(-1);

// A parsed view over one IP packet as delivered by NFQUEUE (the buffer starts
// at the IP header). Read-only: mutation goes through packets/pkt_rewrite.h or
// by building a replacement packet with packets/pkt_build.h.
struct PktView {
  std::span<const std::uint8_t> bytes;
  IpVersion version{IpVersion::v4};
  L4Proto l4{L4Proto::other};
  std::uint8_t protocol{0};  // raw IP protocol / last IPv6 next-header
  std::uint8_t ttl{0};       // IPv4 TTL or IPv6 hop limit
  std::uint16_t ip_id{0};
  std::size_t l3_len{0};  // bytes covered by the IP header + payload
  std::size_t l4_offset{k_no_offset};
  std::size_t payload_offset{k_no_offset};
  std::size_t payload_len{0};
  bool fragmented{false};

  [[nodiscard]] bool has_l4() const {
    return l4_offset != k_no_offset;
  }

  [[nodiscard]] std::span<const std::uint8_t> l4_bytes() const {
    if (!has_l4()) {
      return {};
    }
    return bytes.subspan(l4_offset, l3_len - l4_offset);
  }

  [[nodiscard]] std::span<const std::uint8_t> payload() const {
    if (!has_l4()) {
      return {};
    }
    return bytes.subspan(payload_offset, payload_len);
  }
};

// Parses an IPv4 or IPv6 packet. Checksums are intentionally NOT verified: at
// the egress postrouting hook they may still be CHECKSUM_PARTIAL.
[[nodiscard]] Result<PktView> parse(std::span<const std::uint8_t> packet);

}  // namespace kestrel::pkt
