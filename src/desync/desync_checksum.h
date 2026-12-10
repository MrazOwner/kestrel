#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace kestrel::desync {

// Deliberately corrupts the TCP checksum of a built packet. `ip_header_len` is
// 20 for IPv4 and 40 for IPv6. The kernel transmits raw-socket packets with
// CHECKSUM_NONE, so the broken value reaches the wire unchanged and the server
// drops the segment.
void corrupt_tcp_checksum(std::span<std::uint8_t> packet, std::size_t ip_header_len);

}  // namespace kestrel::desync
