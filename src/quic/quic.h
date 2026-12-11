#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "util/result.h"

namespace kestrel::quic {

// Parsed QUIC Initial long header (RFC 9000/9001). Only the header is parsed:
// the payload stays encrypted, and we never need the Initial keys to build a
// convincing decoy or to fragment the datagram.
struct Initial {
  std::uint32_t version{0};
  std::vector<std::uint8_t> dcid;
  std::vector<std::uint8_t> scid;
  std::vector<std::uint8_t> token;
  std::size_t header_len{0};   // first payload byte (packet number)
  std::size_t payload_len{0};  // declared length field (pn + ciphertext + tag)
  std::size_t packet_len{0};   // header_len + payload_len
};

[[nodiscard]] bool is_initial(std::span<const std::uint8_t> datagram);
[[nodiscard]] Result<Initial> parse_initial(std::span<const std::uint8_t> datagram);

// Builds a decoy Initial: the real header (version, DCID/SCID, token, length)
// stays intact so DPI associates it with the same flow, while the encrypted
// payload is filled from `pattern` (repeated) or random bytes. The datagram is
// capped so it can be sent as a single IP packet on a 1500-byte path.
[[nodiscard]] Result<std::vector<std::uint8_t>> make_fake_initial(
    std::span<const std::uint8_t> real_datagram, std::span<const std::uint8_t> pattern,
    std::size_t max_datagram = 1450);

}  // namespace kestrel::quic
