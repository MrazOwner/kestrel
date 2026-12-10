#include "util/checksum.h"

#include <cstddef>
#include <cstdint>

namespace kestrel::checksum {

namespace {

void accumulate(std::uint32_t& sum, std::span<const std::uint8_t> data) {
  std::size_t i = 0;
  for (; i + 1 < data.size(); i += 2) {
    const std::uint32_t word =
        (static_cast<std::uint32_t>(data[i]) << 8u) | static_cast<std::uint32_t>(data[i + 1]);
    sum += word;
  }
  if (i < data.size()) {
    sum += static_cast<std::uint32_t>(data[i]) << 8u;
  }
}

}  // namespace

std::uint32_t sum_bytes(std::span<const std::uint8_t> data, std::uint32_t initial) {
  std::uint32_t sum = initial;
  accumulate(sum, data);
  return sum;
}

std::uint16_t fold(std::uint32_t sum) {
  while ((sum >> 16u) != 0) {
    sum = (sum & 0xFFFFu) + (sum >> 16u);
  }
  return static_cast<std::uint16_t>(~sum & 0xFFFFu);
}

std::uint16_t internet_checksum(std::span<const std::uint8_t> data) {
  return fold(sum_bytes(data));
}

std::uint16_t transport_v4(std::span<const std::uint8_t> src4, std::span<const std::uint8_t> dst4,
                           std::uint8_t protocol, std::span<const std::uint8_t> segment) {
  std::uint32_t sum = 0;
  accumulate(sum, src4);
  accumulate(sum, dst4);
  // Pseudo-header: zero, protocol, L4 length. The L4 length is derived from the
  // segment span; callers pass exactly the bytes covered by the checksum.
  // IPv4 pseudo-header: src, dst, zero, protocol, 16-bit L4 length.
  // The zero+protocol pair is the 16-bit word 0x00NN, so protocol is added as-is.
  const std::uint32_t length = static_cast<std::uint32_t>(segment.size());
  sum += static_cast<std::uint32_t>(protocol);
  sum += length & 0xFFFFu;
  accumulate(sum, segment);
  return fold(sum);
}

std::uint16_t transport_v6(std::span<const std::uint8_t> src16, std::span<const std::uint8_t> dst16,
                           std::uint8_t next_header, std::span<const std::uint8_t> segment) {
  std::uint32_t sum = 0;
  accumulate(sum, src16);
  accumulate(sum, dst16);
  const std::uint32_t length = static_cast<std::uint32_t>(segment.size());
  sum += length >> 16u;
  sum += length & 0xFFFFu;
  // Next header is a 32-bit field in the IPv6 pseudo-header: 3 zero bytes then
  // the protocol number.
  sum += static_cast<std::uint32_t>(next_header);
  accumulate(sum, segment);
  return fold(sum);
}

}  // namespace kestrel::checksum
