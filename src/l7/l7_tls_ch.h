#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

#include "util/result.h"

namespace kestrel::l7 {

// Parsed ClientHello handshake body (without the TLS record/handshake headers).
struct ClientHelloBody {
  std::string sni;
  // Offset of the SNI host name from the body start.
  std::size_t sni_offset{0};
  // First ALPN protocol (0x0010), e.g. "h3" for QUIC.
  std::string alpn;
  // QUIC transport parameters (0x0039) and TLS key_share (0x0033) presence.
  bool transport_params{false};
  bool key_share{false};
  bool ech{false};
};

// Returns an error for structurally invalid bodies (length fields, extension
// framing); an empty SNI is valid (ECH or no SNI extension).
[[nodiscard]] Result<ClientHelloBody> parse_client_hello_body(std::span<const std::uint8_t> body);

}  // namespace kestrel::l7
