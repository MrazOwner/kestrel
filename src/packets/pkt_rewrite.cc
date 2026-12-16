#include "packets/pkt_rewrite.h"
#include <array>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "packets/pkt.h"
#include "packets/pkt_ipv4.h"
#include "packets/pkt_ipv6.h"
#include "packets/pkt_tcp.h"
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

Result<void> set_tcp_window(std::span<std::uint8_t> packet, std::uint16_t window) {
  const auto parsed = parse(std::span<const std::uint8_t>(packet.data(), packet.size()));
  if (!parsed) {
    return std::unexpected(parsed.error());
  }
  if (parsed->l4 != L4Proto::tcp) {
    return fail(Err::runtime, "rewrite: window update needs TCP");
  }
  bytes::store_be16(packet.data() + parsed->l4_offset + 14, window);
  return recompute_checksums(packet);
}

Result<void> set_tcp_mss(std::vector<std::uint8_t>& packet, std::uint16_t mss) {
  const auto parsed = parse(std::span<const std::uint8_t>(packet.data(), packet.size()));
  if (!parsed) {
    return std::unexpected(parsed.error());
  }
  if (parsed->l4 != L4Proto::tcp) {
    return fail(Err::runtime, "rewrite: MSS update needs TCP");
  }
  const std::size_t tcp_offset = parsed->l4_offset;
  const auto tcp = tcp_parse(parsed->l4_bytes(), parsed->l3_len - parsed->l4_offset);
  if (!tcp) {
    return std::unexpected(tcp.error());
  }
  if ((tcp->flags & 0x0002u) == 0) {
    return fail(Err::runtime, "rewrite: MSS makes sense only on SYN");
  }
  const std::size_t tcp_hdr = tcp->header_len;
  std::size_t option = tcp_offset + k_tcp_min_header;
  const std::size_t options_end = tcp_offset + tcp_hdr;
  while (option + 1 < options_end) {
    const std::uint8_t kind = packet[option];
    if (kind == 0) {
      break;
    }
    if (kind == 1) {
      ++option;
      continue;
    }
    const std::uint8_t length = packet[option + 1];
    if (length < 2 || option + length > options_end) {
      break;
    }
    if (kind == 2 && length == 4) {
      bytes::store_be16(packet.data() + option + 2, mss);
      return recompute_checksums(packet);
    }
    option += length;
  }
  // Insert a fresh MSS option at `option` (before EOL padding if present).
  if (tcp_hdr + 4 > 60) {
    return fail(Err::runtime, "rewrite: TCP options are full, cannot add MSS");
  }
  const std::array<std::uint8_t, 4> mss_option = {2, 4, static_cast<std::uint8_t>(mss >> 8u),
                                                  static_cast<std::uint8_t>(mss & 0xFFu)};
  packet.insert(packet.begin() + static_cast<std::ptrdiff_t>(option), mss_option.begin(),
                mss_option.end());
  // Data offset grows by one 32-bit word; IP lengths grow by four bytes.
  const std::size_t new_hdr = tcp_hdr + 4;
  packet[tcp_offset + 12] =
      static_cast<std::uint8_t>((new_hdr / 4u) << 4u) | (packet[tcp_offset + 12] & 0x0Fu);
  if (parsed->version == IpVersion::v4) {
    const std::uint16_t total = bytes::load_be16(packet.data() + 2);
    bytes::store_be16(packet.data() + 2, static_cast<std::uint16_t>(total + 4));
  } else {
    const std::uint16_t payload_len = bytes::load_be16(packet.data() + 4);
    bytes::store_be16(packet.data() + 4, static_cast<std::uint16_t>(payload_len + 4));
  }
  return recompute_checksums(std::span<std::uint8_t>(packet.data(), packet.size()));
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

Result<void> translate_tcp_sack(std::span<std::uint8_t> packet, std::uint32_t delta,
                                std::uint32_t rewrite_start) {
  const auto parsed = parse(std::span<const std::uint8_t>(packet.data(), packet.size()));
  if (!parsed) {
    return std::unexpected(parsed.error());
  }
  if (parsed->l4 != L4Proto::tcp) {
    return fail(Err::runtime, "rewrite: SACK translation needs TCP");
  }
  const auto tcp = tcp_parse(parsed->l4_bytes(), parsed->l3_len - parsed->l4_offset);
  if (!tcp) {
    return std::unexpected(tcp.error());
  }
  const std::size_t tcp_offset = parsed->l4_offset;
  std::size_t option = tcp_offset + k_tcp_min_header;
  const std::size_t options_end = tcp_offset + tcp->header_len;
  while (option < options_end) {
    const std::uint8_t kind = packet[option];
    if (kind == 0) {
      break;
    }
    if (kind == 1) {
      ++option;
      continue;
    }
    if (option + 2 > options_end) {
      break;
    }
    const std::uint8_t length = packet[option + 1];
    if (length < 2 || option + length > options_end) {
      break;
    }
    if (kind == 5) {
      std::size_t block = option + 2;
      while (block + 8 <= option + length) {
        const std::uint32_t left = bytes::load_be32(packet.data() + block);
        const std::uint32_t right = bytes::load_be32(packet.data() + block + 4);
        const std::uint32_t new_left =
            static_cast<std::int32_t>(left - rewrite_start) > 0 ? left - delta : left;
        const std::uint32_t new_right =
            static_cast<std::int32_t>(right - rewrite_start) > 0 ? right - delta : right;
        bytes::store_be32(packet.data() + block, new_left);
        bytes::store_be32(packet.data() + block + 4, new_right);
        block += 8;
      }
    }
    option += length;
  }
  return recompute_checksums(packet);
}

Result<void> set_tcp_ack(std::span<std::uint8_t> packet, std::uint32_t ack) {
  const auto parsed = parse(std::span<const std::uint8_t>(packet.data(), packet.size()));
  if (!parsed) {
    return std::unexpected(parsed.error());
  }
  if (parsed->l4 != L4Proto::tcp) {
    return fail(Err::runtime, "rewrite: packet has no TCP header");
  }
  bytes::store_be32(packet.data() + parsed->l4_offset + 8, ack);
  return {};
}

}  // namespace kestrel::pkt
