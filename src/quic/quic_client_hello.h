#pragma once

#include <cstdint>
#include <string_view>
#include <vector>

#include "util/result.h"

namespace kestrel::quic {

struct ClientHelloOptions {
  // ALPN carried in the ClientHello; QUIC requires h3 for HTTP/3.
  std::string_view alpn{"h3"};
};

// Builds a QUIC-oriented TLS 1.3 ClientHello handshake message (type 0x01,
// three-byte length and body) that looks like a real client's:
//   - GREASE cipher suite and extension;
//   - 32-byte legacy session id;
//   - TLS 1.3 cipher suites, supported groups, X25519 key share;
//   - SNI, ALPN, supported versions;
//   - QUIC transport parameters (RFC 9000 section 18.2).
// The handshake is meant to be put into a CRYPTO frame of a QUIC Initial.
[[nodiscard]] Result<std::vector<std::uint8_t>> build_client_hello(
    std::string_view sni, const ClientHelloOptions& options = {});

}  // namespace kestrel::quic
