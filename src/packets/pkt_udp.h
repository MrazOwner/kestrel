#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "util/result.h"

namespace kestrel::pkt {

inline constexpr std::size_t k_udp_header = 8;

struct UdpInfo {
  std::uint16_t src_port{0};
  std::uint16_t dst_port{0};
  std::uint16_t length{0};
  std::uint16_t checksum{0};
  std::size_t payload_len{0};
};

[[nodiscard]] Result<UdpInfo> udp_parse(std::span<const std::uint8_t> l4,
                                        std::size_t ip_payload_len);

}  // namespace kestrel::pkt
