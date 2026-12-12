#include "packets/pkt_ipv6.h"

#include <cstddef>
#include <cstdint>

#include <span>
#include "util/bytes.h"

namespace kestrel::pkt {

namespace {

constexpr std::size_t k_off_payload_length = 4;
constexpr std::size_t k_off_next_header = 6;
constexpr std::size_t k_off_hop_limit = 7;
constexpr std::size_t k_off_src = 8;
constexpr std::size_t k_off_dst = 24;

constexpr std::uint8_t k_hdr_hop_by_hop = 0;
constexpr std::uint8_t k_hdr_routing = 43;
constexpr std::uint8_t k_hdr_fragment = 44;
constexpr std::uint8_t k_hdr_auth = 51;
constexpr std::uint8_t k_hdr_dest_opts = 60;

bool is_extension_header(std::uint8_t next_header) {
  return next_header == k_hdr_hop_by_hop || next_header == k_hdr_routing ||
         next_header == k_hdr_fragment || next_header == k_hdr_auth ||
         next_header == k_hdr_dest_opts;
}

}  // namespace

Result<Ipv6Info> ipv6_parse(std::span<const std::uint8_t> packet) {
  if (packet.size() < k_ipv6_header) {
    return fail(Err::runtime, "ipv6: packet shorter than 40 bytes");
  }
  if (static_cast<std::uint8_t>(packet[0] >> 4u) != 6) {
    return fail(Err::runtime, "ipv6: version field is not 6");
  }

  Ipv6Info info;
  info.payload_length = bytes::load_be16(packet.data() + k_off_payload_length);
  info.hop_limit = packet[k_off_hop_limit];
  std::uint8_t next = packet[k_off_next_header];

  const std::size_t total = k_ipv6_header + info.payload_length;
  if (total > packet.size()) {
    return fail(Err::runtime, "ipv6: payload length exceeds the captured buffer");
  }

  std::size_t offset = k_ipv6_header;
  for (unsigned step = 0; step < k_max_ext_headers && is_extension_header(next); ++step) {
    if (offset + 2 > total) {
      return fail(Err::runtime, "ipv6: truncated extension header");
    }
    std::size_t length = 0;
    if (next == k_hdr_fragment) {
      if (offset + 8 > total) {
        return fail(Err::runtime, "ipv6: truncated fragment header");
      }
      const std::uint16_t fragment_field = bytes::load_be16(packet.data() + offset + 2);
      const std::uint16_t fragment_offset =
          static_cast<std::uint16_t>((static_cast<unsigned>(fragment_field) >> 3u) & 0x1FFFu);
      info.fragmented = true;
      info.first_fragment = fragment_offset == 0;
      length = 8;
    } else if (next == k_hdr_auth) {
      length = (static_cast<std::size_t>(packet[offset + 1]) + 2u) * 4u;
    } else {
      length = (static_cast<std::size_t>(packet[offset + 1]) + 1u) * 8u;
    }
    if (offset + length > total) {
      return fail(Err::runtime, "ipv6: extension header exceeds the payload");
    }
    next = packet[offset];
    offset += length;
  }

  info.next_header = next;
  if (is_extension_header(next)) {
    return fail(Err::runtime, "ipv6: extension header chain is too long");
  }
  if (info.fragmented && !info.first_fragment) {
    info.has_l4 = false;
    info.l4_offset = total;
    return info;
  }
  if (offset > total) {
    return fail(Err::runtime, "ipv6: L4 header starts beyond the packet");
  }
  info.l4_offset = offset;
  return info;
}

void ipv6_set_hop_limit(std::span<std::uint8_t> packet, std::uint8_t hop_limit) {
  if (packet.size() < k_ipv6_header) {
    return;
  }
  packet[k_off_hop_limit] = hop_limit;
}

void ipv6_set_payload_length(std::span<std::uint8_t> packet, std::uint16_t length) {
  if (packet.size() < k_ipv6_header) {
    return;
  }
  bytes::store_be16(packet.data() + k_off_payload_length, length);
}

std::span<const std::uint8_t> ipv6_src(std::span<const std::uint8_t> packet) {
  if (packet.size() < k_ipv6_header) {
    return {};
  }
  return packet.subspan(k_off_src, 16);
}

std::span<const std::uint8_t> ipv6_dst(std::span<const std::uint8_t> packet) {
  if (packet.size() < k_ipv6_header) {
    return {};
  }
  return packet.subspan(k_off_dst, 16);
}

}  // namespace kestrel::pkt
