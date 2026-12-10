#include "desync/desync_checksum.h"

#include <cstddef>
#include <cstdint>
#include <span>

namespace kestrel::desync {

void corrupt_tcp_checksum(std::span<std::uint8_t> packet, std::size_t ip_header_len) {
  const std::size_t checksum_offset = ip_header_len + 16;
  if (packet.size() < checksum_offset + 2) {
    return;
  }
  packet[checksum_offset] = static_cast<std::uint8_t>(packet[checksum_offset] ^ 0xFFu);
  packet[checksum_offset + 1] = static_cast<std::uint8_t>(packet[checksum_offset + 1] ^ 0xFFu);
}

}  // namespace kestrel::desync
