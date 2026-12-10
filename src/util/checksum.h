#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace kestrel::checksum {

// RFC 1071 Internet checksum. Returns the checksum value for `data` (one's
// complement of the folded 16-bit sum).
[[nodiscard]] std::uint16_t internet_checksum(std::span<const std::uint8_t> data);

// Folds a 32-bit accumulated sum into a checksum value (one's complement).
[[nodiscard]] std::uint16_t fold(std::uint32_t sum);

// Accumulates 16-bit big-endian words, zero-padding an odd trailing byte.
[[nodiscard]] std::uint32_t sum_bytes(std::span<const std::uint8_t> data,
                                      std::uint32_t initial = 0);

// L4 checksum over the IPv4 pseudo-header (12 bytes) plus `segment`. The caller
// must pass the segment with its checksum field zeroed.
[[nodiscard]] std::uint16_t transport_v4(std::span<const std::uint8_t> src4,
                                         std::span<const std::uint8_t> dst4, std::uint8_t protocol,
                                         std::span<const std::uint8_t> segment);

// Verifies the TCP checksum of a full IPv4/IPv6 packet as it appears on the
// wire (the checksum field is included). Used by the response filter to spot
// injected RSTs that never went through a real TCP stack.
[[nodiscard]] bool tcp_checksum_valid(std::span<const std::uint8_t> packet);

// L4 checksum over the IPv6 pseudo-header (40 bytes) plus `segment`.
[[nodiscard]] std::uint16_t transport_v6(std::span<const std::uint8_t> src16,
                                         std::span<const std::uint8_t> dst16,
                                         std::uint8_t next_header,
                                         std::span<const std::uint8_t> segment);

}  // namespace kestrel::checksum
