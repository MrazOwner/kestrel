#include "packets/pkt_rewrite.h"

#include <cstddef>
#include <cstdint>
#include <span>

#include "packets/pkt.h"
#include "packets/pkt_ipv4.h"
#include "packets/pkt_ipv6.h"
#include "util/bytes.h"
#include "util/checksum.h"

namespace kestrel::pkt {

namespace {

constexpr std::uint8_t k_proto_tcp = 6;
constexpr std::uint8_t k_proto_udp = 17;

constexpr std::size_t k_ipv4_off_checksum = 10;
constexpr std::size_t k_tcp_off_checksum = 16;
constexpr std::size_t k_udp_off_checksum = 6;

}  // namespace

Result<void> recompute_checksums(std::span<std::uint8_t> packet) {
  const auto parsed = parse(std::span<const std::uint8_t>(packet.data(), packet.size()));
  if (!parsed) {
    return std::unexpected(parsed.error());
  }
  const PktView& view = *parsed;
  if (!view.has_l4()) {
    return {};
  }

  if (view.version == IpVersion::v4) {
    const std::size_t header_len = static_cast<std::size_t>(packet[0] & 0x0Fu) * 4u;
    if (header_len < k_ipv4_min_header || header_len > packet.size()) {
      return fail(Err::runtime, "rewrite: invalid IPv4 header length");
    }
    bytes::store_be16(packet.data() + k_ipv4_off_checksum, 0);
    bytes::store_be16(
        packet.data() + k_ipv4_off_checksum,
        checksum::internet_checksum(std::span<const std::uint8_t>(packet.data(), header_len)));
  }

  const std::size_t l4_len = view.l3_len - view.l4_offset;
  std::span<std::uint8_t> segment(packet.data() + view.l4_offset, l4_len);

  if (view.l4 == L4Proto::tcp) {
    bytes::store_be16(segment.data() + k_tcp_off_checksum, 0);
    const bool version4 = view.version == IpVersion::v4;
    const std::uint16_t value =
        version4 ? checksum::transport_v4(std::span<const std::uint8_t>(packet.data() + 12, 4),
                                          std::span<const std::uint8_t>(packet.data() + 16, 4),
                                          k_proto_tcp, segment)
                 : checksum::transport_v6(std::span<const std::uint8_t>(packet.data() + 8, 16),
                                          std::span<const std::uint8_t>(packet.data() + 24, 16),
                                          k_proto_tcp, segment);
    bytes::store_be16(segment.data() + k_tcp_off_checksum, value);
    return {};
  }

  if (view.l4 == L4Proto::udp) {
    bytes::store_be16(segment.data() + k_udp_off_checksum, 0);
    const bool version4 = view.version == IpVersion::v4;
    std::uint16_t value =
        version4 ? checksum::transport_v4(std::span<const std::uint8_t>(packet.data() + 12, 4),
                                          std::span<const std::uint8_t>(packet.data() + 16, 4),
                                          k_proto_udp, segment)
                 : checksum::transport_v6(std::span<const std::uint8_t>(packet.data() + 8, 16),
                                          std::span<const std::uint8_t>(packet.data() + 24, 16),
                                          k_proto_udp, segment);
    if (value == 0) {
      value = 0xFFFF;  // UDP: zero means "no checksum"; transmit 0xFFFF instead
    }
    bytes::store_be16(segment.data() + k_udp_off_checksum, value);
    return {};
  }

  return {};
}

Result<void> set_ttl(std::span<std::uint8_t> packet, std::uint8_t ttl) {
  if (packet.empty()) {
    return fail(Err::runtime, "rewrite: empty packet");
  }
  const std::uint8_t version = static_cast<std::uint8_t>(packet[0] >> 4u);
  if (version == 4) {
    ipv4_set_ttl(packet, ttl);
    return {};
  }
  if (version == 6) {
    ipv6_set_hop_limit(packet, ttl);
    return {};
  }
  return fail(Err::runtime, "rewrite: unsupported IP version");
}

Result<void> set_tcp_seq(std::span<std::uint8_t> packet, std::uint32_t seq) {
  const auto parsed = parse(std::span<const std::uint8_t>(packet.data(), packet.size()));
  if (!parsed) {
    return std::unexpected(parsed.error());
  }
  if (parsed->l4 != L4Proto::tcp) {
    return fail(Err::runtime, "rewrite: packet has no TCP header");
  }
  bytes::store_be32(packet.data() + parsed->l4_offset + 4, seq);
  return {};
}

}  // namespace kestrel::pkt
