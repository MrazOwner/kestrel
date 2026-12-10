#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "util/result.h"

namespace kestrel::pkt {

inline constexpr std::size_t k_tcp_min_header = 20;

enum class TcpFlag : std::uint16_t {
  fin = 0x001,
  syn = 0x002,
  rst = 0x004,
  psh = 0x008,
  ack = 0x010,
  urg = 0x020,
  ece = 0x040,
  cwr = 0x080,
  ns = 0x100,
};

constexpr bool has_flag(std::uint16_t flags, TcpFlag flag) noexcept {
  return (flags & static_cast<std::uint16_t>(flag)) != 0;
}

struct TcpInfo {
  std::uint16_t src_port{0};
  std::uint16_t dst_port{0};
  std::uint32_t seq{0};
  std::uint32_t ack{0};
  std::uint16_t flags{0};  // 9 bits, including NS
  std::uint16_t window{0};
  std::uint16_t checksum{0};
  std::size_t header_len{0};
  std::size_t payload_len{0};
  bool has_mss{false};
  bool has_timestamps{false};
  std::uint32_t tsval{0};
  std::uint32_t tsecr{0};
  bool has_md5{false};
  std::uint16_t mss{0};
};

// `l4` is the TCP header slice; `ip_payload_len` is the number of bytes between
// the IP header and the end of the IP packet (TCP header + payload).
[[nodiscard]] Result<TcpInfo> tcp_parse(std::span<const std::uint8_t> l4,
                                        std::size_t ip_payload_len);

}  // namespace kestrel::pkt
