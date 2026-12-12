#include "packets/pkt_build.h"

#include <cstddef>
#include <cstdint>
#include <vector>

#include <span>
#include "packets/pkt_ipv4.h"
#include "packets/pkt_ipv6.h"
#include "packets/pkt_tcp.h"
#include "packets/pkt_udp.h"
#include "util/bytes.h"
#include "util/checksum.h"

namespace kestrel::pkt {

namespace {

constexpr std::size_t k_ipv4_header_bytes = 20;
constexpr std::uint8_t k_proto_tcp = 6;
constexpr std::uint8_t k_proto_udp = 17;

std::size_t round_up_4(std::size_t value) {
  return (value + 3u) & ~std::size_t{3u};
}

Result<void> validate_sizes(std::size_t ip_header, std::size_t l4_len, std::size_t options) {
  if (l4_len > 0xFFFFu) {
    return fail(Err::runtime, "build: L4 segment is too large");
  }
  if (ip_header + l4_len > 0xFFFFu) {
    return fail(Err::runtime, "build: total packet is too large");
  }
  if (options > 40) {
    return fail(Err::runtime, "build: TCP options exceed 40 bytes");
  }
  return {};
}

void write_ipv4_header(std::vector<std::uint8_t>& out, const BuildSpec& spec, std::uint8_t protocol,
                       std::uint16_t total_length) {
  out[0] = 0x45;
  out[1] = 0;
  bytes::store_be16(out.data() + 2, total_length);
  bytes::store_be16(out.data() + 4, spec.ip_id);
  bytes::store_be16(out.data() + 6, spec.dont_fragment ? 0x4000u : 0u);
  out[8] = spec.ttl;
  out[9] = protocol;
  bytes::store_be16(out.data() + 10, 0);
  for (std::size_t i = 0; i < 4; ++i) {
    out[12 + i] = spec.src[i];
    out[16 + i] = spec.dst[i];
  }
  bytes::store_be16(out.data() + 10, checksum::internet_checksum(std::span<const std::uint8_t>(
                                         out.data(), k_ipv4_header_bytes)));
}

void write_ipv6_header(std::vector<std::uint8_t>& out, const BuildSpec& spec, std::uint8_t protocol,
                       std::uint16_t payload_length) {
  out[0] = 0x60;
  out[1] = 0;
  out[2] = 0;
  out[3] = 0;
  bytes::store_be16(out.data() + 4, payload_length);
  out[6] = protocol;
  out[7] = spec.ttl;
  for (std::size_t i = 0; i < 16; ++i) {
    out[8 + i] = spec.src[i];
    out[24 + i] = spec.dst[i];
  }
}

void write_tcp_header(std::vector<std::uint8_t>& out, std::size_t l4_offset, const BuildSpec& spec,
                      std::size_t options_len) {
  auto* header = out.data() + l4_offset;
  bytes::store_be16(header, spec.sport);
  bytes::store_be16(header + 2, spec.dport);
  bytes::store_be32(header + 4, spec.seq);
  bytes::store_be32(header + 8, spec.ack);
  bytes::store_be16(header + 18, spec.urgent);
  const std::size_t data_offset = (k_tcp_min_header + options_len) / 4u;
  header[12] = static_cast<std::uint8_t>(static_cast<std::size_t>(data_offset) << 4u);
  header[13] = static_cast<std::uint8_t>(spec.flags & 0xFFu);
  const unsigned ns_bit = (static_cast<unsigned>(spec.flags) >> 8u) & 0x01u;
  header[12] = static_cast<std::uint8_t>(static_cast<unsigned>(header[12]) | ns_bit);
  bytes::store_be16(header + 14, spec.window);
  bytes::store_be16(header + 16, 0);
  bytes::store_be16(header + 18, 0);
  if (options_len > 0) {
    for (std::size_t i = 0; i < spec.tcp_options.size(); ++i) {
      header[k_tcp_min_header + i] = spec.tcp_options[i];
    }
    for (std::size_t i = spec.tcp_options.size(); i < options_len; ++i) {
      header[k_tcp_min_header + i] = 0;  // EOL padding
    }
  }
}

std::uint16_t tcp_checksum_for(const std::vector<std::uint8_t>& packet, IpVersion version,
                               std::size_t l4_offset) {
  const std::span<const std::uint8_t> segment(packet.data() + l4_offset, packet.size() - l4_offset);
  if (version == IpVersion::v4) {
    return checksum::transport_v4(std::span<const std::uint8_t>(packet.data() + 12, 4),
                                  std::span<const std::uint8_t>(packet.data() + 16, 4), k_proto_tcp,
                                  segment);
  }
  return checksum::transport_v6(std::span<const std::uint8_t>(packet.data() + 8, 16),
                                std::span<const std::uint8_t>(packet.data() + 24, 16), k_proto_tcp,
                                segment);
}

}  // namespace

Result<std::vector<std::uint8_t>> build_tcp(const BuildSpec& spec) {
  const std::size_t ip_header = spec.version == IpVersion::v4 ? k_ipv4_header_bytes : k_ipv6_header;
  const std::size_t options_len = round_up_4(spec.tcp_options.size());
  const std::size_t l4_len = k_tcp_min_header + options_len + spec.payload.size();
  const auto size_check = validate_sizes(ip_header, l4_len, options_len);
  if (!size_check) {
    return std::unexpected(size_check.error());
  }

  std::vector<std::uint8_t> packet(ip_header + l4_len, 0);
  if (spec.version == IpVersion::v4) {
    write_ipv4_header(packet, spec, k_proto_tcp, static_cast<std::uint16_t>(ip_header + l4_len));
  } else {
    write_ipv6_header(packet, spec, k_proto_tcp, static_cast<std::uint16_t>(l4_len));
  }
  write_tcp_header(packet, ip_header, spec, options_len);
  for (std::size_t i = 0; i < spec.payload.size(); ++i) {
    packet[ip_header + k_tcp_min_header + options_len + i] = spec.payload[i];
  }
  bytes::store_be16(packet.data() + ip_header + 16,
                    tcp_checksum_for(packet, spec.version, ip_header));
  return packet;
}

Result<std::vector<std::uint8_t>> build_udp(const BuildSpec& spec) {
  const std::size_t ip_header = spec.version == IpVersion::v4 ? k_ipv4_header_bytes : k_ipv6_header;
  const std::size_t l4_len = k_udp_header + spec.payload.size();
  const auto size_check = validate_sizes(ip_header, l4_len, 0);
  if (!size_check) {
    return std::unexpected(size_check.error());
  }

  std::vector<std::uint8_t> packet(ip_header + l4_len, 0);
  if (spec.version == IpVersion::v4) {
    write_ipv4_header(packet, spec, k_proto_udp, static_cast<std::uint16_t>(ip_header + l4_len));
  } else {
    write_ipv6_header(packet, spec, k_proto_udp, static_cast<std::uint16_t>(l4_len));
  }

  auto* header = packet.data() + ip_header;
  bytes::store_be16(header, spec.sport);
  bytes::store_be16(header + 2, spec.dport);
  bytes::store_be16(header + 4, static_cast<std::uint16_t>(l4_len));
  bytes::store_be16(header + 6, 0);
  for (std::size_t i = 0; i < spec.payload.size(); ++i) {
    packet[ip_header + k_udp_header + i] = spec.payload[i];
  }

  const std::span<const std::uint8_t> segment(packet.data() + ip_header, l4_len);
  std::uint16_t value = 0;
  if (spec.version == IpVersion::v4) {
    value = checksum::transport_v4(std::span<const std::uint8_t>(packet.data() + 12, 4),
                                   std::span<const std::uint8_t>(packet.data() + 16, 4),
                                   k_proto_udp, segment);
    if (value == 0) {
      value = 0xFFFF;  // UDP: zero checksum means "not computed"
    }
  } else {
    value = checksum::transport_v6(std::span<const std::uint8_t>(packet.data() + 8, 16),
                                   std::span<const std::uint8_t>(packet.data() + 24, 16),
                                   k_proto_udp, segment);
    if (value == 0) {
      value = 0xFFFF;
    }
  }
  bytes::store_be16(packet.data() + ip_header + 6, value);
  return packet;
}

}  // namespace kestrel::pkt
