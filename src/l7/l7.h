#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace kestrel::l7 {

enum class Proto : std::uint8_t {
  unknown = 0,
  tls = 1,
  http = 2,
  quic = 3,
  udp = 4,
  stun = 5,
  rtp = 6
};

struct Info {
  Proto proto{Proto::unknown};
  // TLS handshake starts in this payload but more bytes are needed.
  bool needs_more{false};
  std::size_t expected{0};
  std::string host;  // SNI or HTTP Host, empty when unknown
  bool ech{false};
};

// Cheap classification from the first payload bytes.
[[nodiscard]] Proto classify(std::span<const std::uint8_t> payload);

[[nodiscard]] bool looks_like_tls_handshake(std::span<const std::uint8_t> payload);

struct HttpHost {
  std::string host;
  // Offset of the host value from the payload start (usable as a split marker).
  std::size_t offset{0};
};

// Extracts the Host header value from an HTTP/1.x request. Returns nullopt when
// the request line or header block is incomplete/invalid.
[[nodiscard]] std::optional<HttpHost> parse_http_host(std::span<const std::uint8_t> payload);

}  // namespace kestrel::l7
