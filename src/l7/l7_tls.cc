#include "l7/l7_tls.h"

#include <cstddef>
#include <cstdint>
#include <span>

#include "util/bytes.h"

namespace kestrel::l7 {

namespace {

constexpr std::uint8_t k_record_handshake = 22;
constexpr std::uint8_t k_handshake_client_hello = 1;
constexpr std::size_t k_record_header = 5;
constexpr std::size_t k_handshake_header = 4;
constexpr std::size_t k_max_record = 18432;  // 16 KiB plaintext + overhead
constexpr std::size_t k_session_id_max = 32;
constexpr std::size_t k_min_body = 2 + 32 + 1 + 2 + 2 + 1 + 1;

constexpr std::uint16_t k_ext_server_name = 0;
constexpr std::uint16_t k_ext_ech = 0xFE0D;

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

bool read_u16(std::span<const std::uint8_t> data, std::size_t offset, std::uint16_t& out) {
  return bytes::get_be16(data, offset, out);
}

bool parse_server_name(std::span<const std::uint8_t> extension, std::string& sni,
                       std::size_t& name_offset) {
  if (extension.size() < 2) {
    return false;
  }
  const std::size_t list_length = bytes::load_be16(extension.data());
  if (list_length + 2 > extension.size()) {
    return false;
  }
  std::size_t offset = 2;
  const std::size_t end = 2 + list_length;
  while (offset + 3 <= end) {
    const std::uint8_t name_type = extension[offset];
    const std::uint16_t name_length = bytes::load_be16(extension.data() + offset + 1);
    offset += 3;
    if (offset + name_length > end) {
      return false;
    }
    if (name_type == 0 && sni.empty()) {
      sni.assign(reinterpret_cast<const char*>(extension.data() + offset), name_length);
      name_offset = offset;
    }
    offset += name_length;
  }
  return offset == end;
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
  if (body.size() < k_min_body) {
    return malformed();
  }

  std::size_t offset = 0;
  offset += 2 + 32;  // legacy_version + random
  const std::size_t session_id_length = body[offset];
  ++offset;
  if (session_id_length > k_session_id_max || offset + session_id_length > body.size()) {
    return malformed();
  }
  offset += session_id_length;

  std::uint16_t cipher_suites_length = 0;
  if (!read_u16(body, offset, cipher_suites_length)) {
    return malformed();
  }
  offset += 2;
  if (cipher_suites_length == 0 || cipher_suites_length % 2 != 0 ||
      offset + cipher_suites_length > body.size()) {
    return malformed();
  }
  offset += cipher_suites_length;

  if (offset + 1 > body.size()) {
    return malformed();
  }
  const std::size_t compression_length = body[offset];
  ++offset;
  if (compression_length == 0 || offset + compression_length > body.size()) {
    return malformed();
  }
  offset += compression_length;

  ClientHello hello;
  hello.status = HelloStatus::ok;
  hello.total_length = total;

  if (offset == body.size()) {
    return hello;  // no extensions at all
  }
  std::uint16_t extensions_length = 0;
  if (!read_u16(body, offset, extensions_length)) {
    return malformed();
  }
  offset += 2;
  if (offset + extensions_length != body.size()) {
    return malformed();
  }

  const std::size_t extensions_end = offset + extensions_length;
  while (offset + 4 <= extensions_end) {
    const std::uint16_t type = bytes::load_be16(body.data() + offset);
    const std::uint16_t length = bytes::load_be16(body.data() + offset + 2);
    offset += 4;
    if (offset + length > extensions_end) {
      return malformed();
    }
    const std::span<const std::uint8_t> extension = body.subspan(offset, length);
    if (type == k_ext_server_name) {
      const std::size_t extension_offset_in_body = offset;
      std::size_t name_offset = 0;
      if (!parse_server_name(extension, hello.sni, name_offset)) {
        return malformed();
      }
      // stream = 5 (record) + 4 (handshake) + body
      hello.sni_offset =
          k_record_header + k_handshake_header + extension_offset_in_body + name_offset;
    } else if (type == k_ext_ech) {
      hello.ech = true;
    }
    offset += length;
  }
  if (offset != extensions_end) {
    return malformed();
  }
  return hello;
}

}  // namespace kestrel::l7
