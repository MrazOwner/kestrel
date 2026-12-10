#include "desync/desync_ipopt.h"

#include <cstddef>
#include <cstdint>
#include <vector>

#include "util/bytes.h"

namespace kestrel::desync {

namespace {

constexpr std::size_t k_ipv6_header = 40;
constexpr std::size_t k_extension_len = 8;
constexpr std::uint8_t k_next_hop_by_hop = 0;
constexpr std::uint8_t k_next_dest_opts = 60;

}  // namespace

std::uint16_t ip_id_for_sequence(std::uint32_t sequence) {
  return static_cast<std::uint16_t>(sequence & 0xFFFFu);
}

bool add_ipv6_extension_headers(std::vector<std::uint8_t>& packet, unsigned count) {
  if (count == 0 || count > 2 || packet.size() < k_ipv6_header) {
    return false;
  }
  if ((packet[0] >> 4u) != 6) {
    return false;
  }

  const std::uint8_t original_next = packet[6];
  std::vector<std::uint8_t> headers;
  headers.reserve(k_extension_len * count);
  for (unsigned index = 0; index < count; ++index) {
    const bool last = index + 1 == count;
    const std::uint8_t next = last ? original_next : k_next_dest_opts;
    headers.push_back(next);
    headers.push_back(0);  // header length: 8 bytes
    // PadN option (type 1, length 4) fills the remaining 6 bytes.
    headers.push_back(1);
    headers.push_back(4);
    for (int i = 0; i < 4; ++i) {
      headers.push_back(0);
    }
  }

  const std::uint16_t payload_length = bytes::load_be16(packet.data() + 4);
  bytes::store_be16(packet.data() + 4, static_cast<std::uint16_t>(payload_length + headers.size()));
  packet[6] = count >= 1 ? k_next_hop_by_hop : original_next;
  packet.insert(packet.begin() + static_cast<std::ptrdiff_t>(k_ipv6_header), headers.begin(),
                headers.end());
  return true;
}

}  // namespace kestrel::desync
