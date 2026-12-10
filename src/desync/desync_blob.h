#pragma once

#include <cstdint>
#include <string_view>
#include <vector>

namespace kestrel::desync {

// Builds a structurally valid TLS ClientHello for fake packets. The blob is
// generated from a template so no external data files are needed and the packet
// looks like a real handshake to a DPI that parses TLS (SNI included).
[[nodiscard]] std::vector<std::uint8_t> tls_client_hello(std::string_view server_name);

}  // namespace kestrel::desync
