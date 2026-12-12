#include "packets/pkt_tcp.h"

#include <cstddef>
#include <cstdint>

#include <span>
#include "util/bytes.h"

namespace kestrel::pkt {

namespace {

constexpr std::size_t k_off_src_port = 0;
constexpr std::size_t k_off_dst_port = 2;
constexpr std::size_t k_off_seq = 4;
constexpr std::size_t k_off_ack = 8;
constexpr std::size_t k_off_flags = 12;
constexpr std::size_t k_off_window = 14;
constexpr std::size_t k_off_checksum = 16;

constexpr std::uint8_t k_opt_end = 0;
constexpr std::uint8_t k_opt_nop = 1;
constexpr std::uint8_t k_opt_mss = 2;
constexpr std::uint8_t k_opt_timestamps = 8;
constexpr std::uint8_t k_opt_md5 = 19;

}  // namespace

Result<TcpInfo> tcp_parse(std::span<const std::uint8_t> l4, std::size_t ip_payload_len) {
  if (l4.size() < k_tcp_min_header) {
    return fail(Err::runtime, "tcp: header shorter than 20 bytes");
  }
  const std::size_t header_len = static_cast<std::size_t>(l4[k_off_flags] >> 4u) * 4u;
  if (header_len < k_tcp_min_header || header_len > l4.size()) {
    return fail(Err::runtime, "tcp: invalid data offset");
  }
  if (header_len > ip_payload_len) {
    return fail(Err::runtime, "tcp: header exceeds the IP payload");
  }

  TcpInfo info;
  info.src_port = bytes::load_be16(l4.data() + k_off_src_port);
  info.dst_port = bytes::load_be16(l4.data() + k_off_dst_port);
  info.seq = bytes::load_be32(l4.data() + k_off_seq);
  info.ack = bytes::load_be32(l4.data() + k_off_ack);
  info.flags =
      static_cast<std::uint16_t>(((static_cast<std::uint16_t>(l4[k_off_flags]) & 0x01u) << 8u) |
                                 static_cast<std::uint16_t>(l4[k_off_flags + 1]));
  info.window = bytes::load_be16(l4.data() + k_off_window);
  info.checksum = bytes::load_be16(l4.data() + k_off_checksum);
  info.header_len = header_len;
  info.payload_len = ip_payload_len - header_len;

  std::size_t offset = k_tcp_min_header;
  while (offset < header_len) {
    const std::uint8_t kind = l4[offset];
    if (kind == k_opt_end) {
      break;
    }
    if (kind == k_opt_nop) {
      ++offset;
      continue;
    }
    if (offset + 2 > header_len) {
      return fail(Err::runtime, "tcp: truncated option header");
    }
    const std::size_t length = l4[offset + 1];
    if (length < 2 || offset + length > header_len) {
      return fail(Err::runtime, "tcp: invalid option length");
    }
    if (kind == k_opt_mss && length == 4) {
      info.has_mss = true;
      info.mss = bytes::load_be16(l4.data() + offset + 2);
    } else if (kind == k_opt_timestamps && length == 10) {
      info.has_timestamps = true;
      info.tsval = bytes::load_be32(l4.data() + offset + 2);
      info.tsecr = bytes::load_be32(l4.data() + offset + 6);
    } else if (kind == k_opt_md5) {
      info.has_md5 = true;
    }
    offset += length;
  }

  return info;
}

}  // namespace kestrel::pkt
