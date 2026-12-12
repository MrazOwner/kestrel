#include "quic/quic.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <utility>
#include "util/bytes.h"
#include "util/rand.h"

namespace kestrel::quic {

namespace {

constexpr std::uint32_t k_version_1 = 1;
constexpr std::uint8_t k_long_header = 0x80;
constexpr std::uint8_t k_fixed_bit = 0x40;
constexpr std::uint8_t k_type_mask = 0x30;
constexpr std::uint8_t k_initial_type = 0x00;
constexpr std::size_t k_max_cid = 20;
constexpr std::size_t k_min_initial = 1200;  // RFC 9000 minimum datagram size

// RFC 9000 varint: 1, 2, 4 or 8 bytes, 2-bit length prefix.
bool read_varint(std::span<const std::uint8_t> data, std::size_t& offset, std::uint64_t& value) {
  if (offset >= data.size()) {
    return false;
  }
  const std::uint8_t prefix = static_cast<std::uint8_t>(data[offset] >> 6u);
  const std::size_t length = static_cast<std::size_t>(1) << prefix;
  if (offset + length > data.size()) {
    return false;
  }
  std::uint64_t parsed = data[offset] & 0x3Fu;
  for (std::size_t i = 1; i < length; ++i) {
    parsed = (parsed << 8u) | data[offset + i];
  }
  offset += length;
  value = parsed;
  return true;
}

}  // namespace

bool is_initial(std::span<const std::uint8_t> datagram) {
  if (datagram.size() < 7 || (datagram[0] & k_long_header) == 0) {
    return false;
  }
  return (datagram[0] & k_fixed_bit) != 0 && (datagram[0] & k_type_mask) == k_initial_type;
}

Result<Initial> parse_initial(std::span<const std::uint8_t> datagram) {
  if (!is_initial(datagram)) {
    return fail(Err::runtime, "quic: not a QUIC Initial long header");
  }
  const std::uint32_t version = bytes::load_be32(datagram.data() + 1);
  if (version != k_version_1) {
    return fail(Err::runtime, "quic: unsupported QUIC version (only v1)");
  }

  std::size_t offset = 5;
  const std::size_t dcid_len = datagram[offset++];
  if (dcid_len > k_max_cid || offset + dcid_len > datagram.size()) {
    return fail(Err::runtime, "quic: invalid DCID length");
  }
  std::vector<std::uint8_t> dcid(datagram.begin() + static_cast<std::ptrdiff_t>(offset),
                                 datagram.begin() + static_cast<std::ptrdiff_t>(offset + dcid_len));
  offset += dcid_len;

  if (offset + 1 > datagram.size()) {
    return fail(Err::runtime, "quic: truncated SCID length");
  }
  const std::size_t scid_len = datagram[offset++];
  if (scid_len > k_max_cid || offset + scid_len > datagram.size()) {
    return fail(Err::runtime, "quic: invalid SCID length");
  }
  std::vector<std::uint8_t> scid(datagram.begin() + static_cast<std::ptrdiff_t>(offset),
                                 datagram.begin() + static_cast<std::ptrdiff_t>(offset + scid_len));
  offset += scid_len;

  std::uint64_t token_len = 0;
  if (!read_varint(datagram, offset, token_len) || token_len > datagram.size() - offset) {
    return fail(Err::runtime, "quic: invalid token length");
  }
  std::vector<std::uint8_t> token(
      datagram.begin() + static_cast<std::ptrdiff_t>(offset),
      datagram.begin() + static_cast<std::ptrdiff_t>(offset + token_len));
  offset += static_cast<std::size_t>(token_len);

  std::uint64_t length = 0;
  if (!read_varint(datagram, offset, length) || length == 0) {
    return fail(Err::runtime, "quic: invalid payload length");
  }
  Initial initial;
  initial.version = version;
  initial.dcid = std::move(dcid);
  initial.scid = std::move(scid);
  initial.token = std::move(token);
  initial.header_len = offset;
  initial.payload_len = static_cast<std::size_t>(length);
  if (initial.header_len + initial.payload_len > datagram.size()) {
    return fail(Err::runtime, "quic: truncated Initial payload");
  }
  initial.packet_len = initial.header_len + initial.payload_len;
  return initial;
}

Result<std::vector<std::uint8_t>> make_fake_initial(std::span<const std::uint8_t> real_datagram,
                                                    std::span<const std::uint8_t> pattern,
                                                    std::size_t max_datagram) {
  const auto initial = parse_initial(real_datagram);
  if (!initial) {
    return std::unexpected(initial.error());
  }
  if (initial->packet_len > max_datagram) {
    return fail(Err::runtime, "quic: Initial is " + std::to_string(initial->packet_len) +
                                  " bytes, larger than the fake cap " +
                                  std::to_string(max_datagram));
  }
  if (initial->packet_len < k_min_initial / 2) {
    return fail(Err::runtime, "quic: Initial payload is unexpectedly small");
  }

  std::vector<std::uint8_t> fake(
      real_datagram.begin(),
      real_datagram.begin() + static_cast<std::ptrdiff_t>(initial->header_len));
  const std::size_t payload = initial->payload_len;
  const std::size_t base = fake.size();
  fake.resize(base + payload);
  if (pattern.empty()) {
    rand::fill(std::span<std::uint8_t>(fake.data() + base, payload));
  } else {
    for (std::size_t i = 0; i < payload; ++i) {
      fake[base + i] = pattern[i % pattern.size()];
    }
  }
  return fake;
}

}  // namespace kestrel::quic
