#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "l7/l7_tls_ch.h"
#include "util/result.h"

namespace kestrel::quic {

// QUIC v1 Initial secrets (RFC 9001 §5.2), client direction.
struct InitialKeys {
  std::array<std::uint8_t, 16> key{};
  std::array<std::uint8_t, 12> iv{};
  std::array<std::uint8_t, 16> hp{};
};

[[nodiscard]] Result<InitialKeys> derive_client_keys(std::span<const std::uint8_t> dcid);

// Removes header protection, authenticates and decrypts an Initial packet.
// Returns the plaintext (frames) without the packet number.
[[nodiscard]] Result<std::vector<std::uint8_t>> decrypt_initial(
    std::span<const std::uint8_t> datagram);

// Decrypts the Initial, reassembles CRYPTO frames and parses the ClientHello
// body: SNI, ALPN, QUIC transport parameters and key_share presence.
[[nodiscard]] Result<l7::ClientHelloBody> extract_client_hello(
    std::span<const std::uint8_t> datagram);

// Returns just the SNI from extract_client_hello (empty for ECH/no SNI).
[[nodiscard]] Result<std::string> extract_client_sni(std::span<const std::uint8_t> datagram);

// Builds a fully crypto-valid client Initial: random DCID/SCID, keys derived
// from that DCID, a real TLS ClientHello with the requested SNI, padded to the
// QUIC minimum datagram size and encrypted/protected per RFC 9001. DPI can
// decrypt it and sees a plausible SNI; the server will drop it if we send it
// with a low TTL or a broken UDP checksum.
[[nodiscard]] Result<std::vector<std::uint8_t>> build_fake_initial(std::string_view sni,
                                                                   std::size_t min_datagram = 1200,
                                                                   std::string_view alpn = "h3");

}  // namespace kestrel::quic
