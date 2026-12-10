#pragma once

#include <cstdint>
#include <vector>

namespace kestrel::desync {

// IPv4 identification mimicry: pretend the fake belongs to the same ID sequence
// as the client's own traffic instead of using a random value.
[[nodiscard]] std::uint16_t ip_id_for_sequence(std::uint32_t sequence);

// Inserts IPv6 extension headers right after the fixed header:
//   1 = hop-by-hop
//   2 = hop-by-hop + destination options (a combination DPI rarely handles)
// Returns false when the packet is not IPv6 or `count` is out of range.
[[nodiscard]] bool add_ipv6_extension_headers(std::vector<std::uint8_t>& packet, unsigned count);

}  // namespace kestrel::desync
