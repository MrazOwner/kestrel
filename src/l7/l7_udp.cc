#include "l7/l7_udp.h"

#include <cstddef>
#include <cstdint>
#include <span>

namespace kestrel::l7 {

namespace {

constexpr std::size_t k_stun_header = 20;
constexpr std::uint32_t k_stun_magic = 0x2112A442u;
constexpr std::size_t k_rtp_header = 12;

}  // namespace

Proto classify_udp(std::span<const std::uint8_t> payload) {
  if (payload.size() >= k_stun_header) {
    const std::uint32_t magic = (static_cast<std::uint32_t>(payload[4]) << 24u) |
                                (static_cast<std::uint32_t>(payload[5]) << 16u) |
                                (static_cast<std::uint32_t>(payload[6]) << 8u) |
                                static_cast<std::uint32_t>(payload[7]);
    if (magic == k_stun_magic) {
      return Proto::stun;
    }
  }
  if (payload.size() >= k_rtp_header && (payload[0] >> 6u) == 2) {
    // RTP: version 2; payload type is the low 7 bits of byte 1.
    return Proto::rtp;
  }
  return Proto::udp;
}

}  // namespace kestrel::l7
