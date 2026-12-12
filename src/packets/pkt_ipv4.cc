#include "packets/pkt_ipv4.h"

#include <cstddef>
#include <cstdint>
#include <string>

#include <span>
#include "util/bytes.h"
#include "util/checksum.h"

namespace kestrel::pkt {

namespace {

constexpr std::size_t k_off_total_length = 2;
constexpr std::size_t k_off_id = 4;
constexpr std::size_t k_off_frag = 6;
constexpr std::size_t k_off_ttl = 8;
constexpr std::size_t k_off_protocol = 9;
constexpr std::size_t k_off_checksum = 10;
constexpr std::size_t k_off_src = 12;
constexpr std::size_t k_off_dst = 16;

}  // namespace

Result<Ipv4Info> ipv4_parse(std::span<const std::uint8_t> packet) {
  if (packet.size() < k_ipv4_min_header) {
    return fail(Err::runtime, "ipv4: packet shorter than 20 bytes");
  }
  const std::uint8_t version = static_cast<std::uint8_t>(packet[0] >> 4u);
  if (version != 4) {
    return fail(Err::runtime, "ipv4: version field is not 4");
  }
  const std::size_t header_len = static_cast<std::size_t>(packet[0] & 0x0Fu) * 4u;
  if (header_len < k_ipv4_min_header || header_len > packet.size()) {
    return fail(Err::runtime, "ipv4: invalid header length");
  }

  Ipv4Info info;
  info.header_len = header_len;
  info.total_length = bytes::load_be16(packet.data() + k_off_total_length);
  info.protocol = packet[k_off_protocol];
  info.ttl = packet[k_off_ttl];
  info.id = bytes::load_be16(packet.data() + k_off_id);
  const std::uint16_t fragment_field = bytes::load_be16(packet.data() + k_off_frag);
  info.more_fragments = (fragment_field & 0x2000u) != 0;
  info.fragment_offset = static_cast<std::uint16_t>((fragment_field & 0x1FFFu) * 8u);

  if (info.total_length < header_len) {
    return fail(Err::runtime, "ipv4: total length is smaller than the header");
  }
  if (info.total_length > packet.size()) {
    return fail(Err::runtime, "ipv4: total length " + std::to_string(info.total_length) +
                                  " exceeds the captured buffer " + std::to_string(packet.size()));
  }
  return info;
}

std::uint16_t ipv4_header_checksum(std::span<const std::uint8_t> header) {
  return checksum::internet_checksum(header);
}

bool ipv4_header_checksum_valid(std::span<const std::uint8_t> header) {
  // With the checksum field included, a valid header folds to 0xFFFF.
  return checksum::sum_bytes(header) == 0xFFFFu;
}

void ipv4_set_ttl(std::span<std::uint8_t> packet, std::uint8_t ttl) {
  if (packet.size() < k_ipv4_min_header) {
    return;
  }
  packet[k_off_ttl] = ttl;
  const std::size_t header_len = static_cast<std::size_t>(packet[0] & 0x0Fu) * 4u;
  if (header_len < k_ipv4_min_header || header_len > packet.size()) {
    return;
  }
  bytes::store_be16(packet.data() + k_off_checksum, 0);
  bytes::store_be16(packet.data() + k_off_checksum,
                    checksum::internet_checksum(packet.first(header_len)));
}

void ipv4_set_total_length(std::span<std::uint8_t> packet, std::uint16_t length) {
  if (packet.size() < k_ipv4_min_header) {
    return;
  }
  bytes::store_be16(packet.data() + k_off_total_length, length);
}

void ipv4_set_id(std::span<std::uint8_t> packet, std::uint16_t id) {
  if (packet.size() < k_ipv4_min_header) {
    return;
  }
  bytes::store_be16(packet.data() + k_off_id, id);
  const std::size_t header_len = static_cast<std::size_t>(packet[0] & 0x0Fu) * 4u;
  if (header_len < k_ipv4_min_header || header_len > packet.size()) {
    return;
  }
  bytes::store_be16(packet.data() + k_off_checksum, 0);
  bytes::store_be16(packet.data() + k_off_checksum,
                    checksum::internet_checksum(packet.first(header_len)));
}

std::span<const std::uint8_t> ipv4_src(std::span<const std::uint8_t> packet) {
  if (packet.size() < k_ipv4_min_header) {
    return {};
  }
  return packet.subspan(k_off_src, 4);
}

std::span<const std::uint8_t> ipv4_dst(std::span<const std::uint8_t> packet) {
  if (packet.size() < k_ipv4_min_header) {
    return {};
  }
  return packet.subspan(k_off_dst, 4);
}

}  // namespace kestrel::pkt
