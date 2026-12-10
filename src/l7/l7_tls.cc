#include "l7/l7_tls.h"

#include <cstddef>
#include <cstdint>
#include <span>

#include "l7/l7_tls_ch.h"
#include "util/bytes.h"

namespace kestrel::l7 {

namespace {

constexpr std::uint8_t k_record_handshake = 22;
constexpr std::uint8_t k_handshake_client_hello = 1;
constexpr std::size_t k_record_header = 5;
constexpr std::size_t k_handshake_header = 4;
constexpr std::size_t k_max_record = 18432;  // 16 KiB plaintext + overhead

ClientHello malformed() {
  ClientHello result;
  result.status = HelloStatus::malformed;
  return result;
}

ClientHello need_more(std::size_t needed) {
  ClientHello result;
  result.status = HelloStatus::need_more;
  result.needed = needed;
  return result;
}

}  // namespace

ClientHello parse_client_hello(std::span<const std::uint8_t> stream) {
  if (stream.size() < k_record_header) {
    return need_more(k_record_header);
  }
  if (stream[0] != k_record_handshake) {
    return malformed();
  }
  if (stream[1] != 3) {
    return malformed();
  }
  const std::size_t record_length = bytes::load_be16(stream.data() + 3);
  if (record_length < k_handshake_header || record_length > k_max_record) {
    return malformed();
  }
  const std::size_t total = k_record_header + record_length;
  if (stream.size() < total) {
    return need_more(total);
  }

  const std::span<const std::uint8_t> record = stream.subspan(k_record_header, record_length);
  if (record[0] != k_handshake_client_hello) {
    return malformed();
  }
  const std::size_t handshake_length = (static_cast<std::size_t>(record[1]) << 16u) |
                                       (static_cast<std::size_t>(record[2]) << 8u) |
                                       static_cast<std::size_t>(record[3]);
  if (handshake_length + k_handshake_header != record_length) {
    return malformed();
  }

  const std::span<const std::uint8_t> body = record.subspan(k_handshake_header);
  const auto parsed = parse_client_hello_body(body);
  if (!parsed) {
    return malformed();
  }

  ClientHello hello;
  hello.status = HelloStatus::ok;
  hello.total_length = total;
  hello.sni = parsed->sni;
  hello.ech = parsed->ech;
  // stream layout: record header + handshake header + body
  hello.sni_offset = k_record_header + k_handshake_header + parsed->sni_offset;
  return hello;
}

}  // namespace kestrel::l7
