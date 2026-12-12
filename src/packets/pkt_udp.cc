#include "packets/pkt_udp.h"

#include <cstddef>
#include <cstdint>

#include <span>
#include "util/bytes.h"

namespace kestrel::pkt {

Result<UdpInfo> udp_parse(std::span<const std::uint8_t> l4, std::size_t ip_payload_len) {
  if (l4.size() < k_udp_header) {
    return fail(Err::runtime, "udp: header shorter than 8 bytes");
  }
  UdpInfo info;
  info.src_port = bytes::load_be16(l4.data());
  info.dst_port = bytes::load_be16(l4.data() + 2);
  info.length = bytes::load_be16(l4.data() + 4);
  info.checksum = bytes::load_be16(l4.data() + 6);

  if (info.length < k_udp_header) {
    return fail(Err::runtime, "udp: length field is smaller than the header");
  }
  if (info.length > ip_payload_len) {
    return fail(Err::runtime, "udp: length field exceeds the IP payload");
  }
  info.payload_len = info.length - k_udp_header;
  return info;
}

}  // namespace kestrel::pkt
