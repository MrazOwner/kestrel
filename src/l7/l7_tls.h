#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace kestrel::l7 {

enum class HelloStatus : std::uint8_t { need_more = 0, ok = 1, malformed = 2 };

// Result of looking at a contiguous TLS byte stream that is expected to start
// with a ClientHello record.
struct ClientHello {
  HelloStatus status{HelloStatus::need_more};
  // When status == need_more: how many stream bytes are required to decide.
  std::size_t needed{0};
  // When status == ok: total length of the TLS record in the stream.
  std::size_t total_length{0};
  std::string sni;
  // Offset of the SNI host name bytes from the start of the TLS stream.
  std::size_t sni_offset{0};
  bool ech{false};
};

// Parses one TLS ClientHello record (handshake content type 22). The record must
// contain the whole ClientHello: this is the normal case for TLS over TCP.
// Structural problems are reported as malformed; a short buffer as need_more.
[[nodiscard]] ClientHello parse_client_hello(std::span<const std::uint8_t> stream);

}  // namespace kestrel::l7
