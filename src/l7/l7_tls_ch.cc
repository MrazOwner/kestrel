#include "l7/l7_tls_ch.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

#include "util/bytes.h"

namespace kestrel::l7 {

namespace {

constexpr std::size_t k_min_body = 2 + 32 + 1 + 2 + 2 + 1 + 1;
constexpr std::size_t k_session_id_max = 32;
constexpr std::uint16_t k_ext_server_name = 0;
constexpr std::uint16_t k_ext_ech = 0xFE0D;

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

Result<ClientHelloBody> parse_client_hello_body(std::span<const std::uint8_t> body) {
  if (body.size() < k_min_body) {
    return fail(Err::runtime, "tls: client hello body is too short");
  }

  std::size_t offset = 0;
  offset += 2 + 32;  // legacy_version + random
  const std::size_t session_id_length = body[offset];
  ++offset;
  if (session_id_length > k_session_id_max || offset + session_id_length > body.size()) {
    return fail(Err::runtime, "tls: invalid session id");
  }
  offset += session_id_length;

  std::uint16_t cipher_suites_length = 0;
  if (!bytes::get_be16(body, offset, cipher_suites_length)) {
    return fail(Err::runtime, "tls: truncated cipher suites");
  }
  offset += 2;
  if (cipher_suites_length == 0 || cipher_suites_length % 2 != 0 ||
      offset + cipher_suites_length > body.size()) {
    return fail(Err::runtime, "tls: invalid cipher suites length");
  }
  offset += cipher_suites_length;

  if (offset + 1 > body.size()) {
    return fail(Err::runtime, "tls: truncated compression methods");
  }
  const std::size_t compression_length = body[offset];
  ++offset;
  if (compression_length == 0 || offset + compression_length > body.size()) {
    return fail(Err::runtime, "tls: invalid compression methods");
  }
  offset += compression_length;

  ClientHelloBody parsed;
  if (offset == body.size()) {
    return parsed;  // no extensions at all
  }

  std::uint16_t extensions_length = 0;
  if (!bytes::get_be16(body, offset, extensions_length)) {
    return fail(Err::runtime, "tls: truncated extensions length");
  }
  offset += 2;
  if (offset + extensions_length != body.size()) {
    return fail(Err::runtime, "tls: extensions length mismatch");
  }

  const std::size_t extensions_end = offset + extensions_length;
  while (offset + 4 <= extensions_end) {
    const std::uint16_t type = bytes::load_be16(body.data() + offset);
    const std::uint16_t length = bytes::load_be16(body.data() + offset + 2);
    offset += 4;
    if (offset + length > extensions_end) {
      return fail(Err::runtime, "tls: extension exceeds the extensions block");
    }
    const std::span<const std::uint8_t> extension = body.subspan(offset, length);
    if (type == k_ext_server_name) {
      std::size_t name_offset = 0;
      if (!parse_server_name(extension, parsed.sni, name_offset)) {
        return fail(Err::runtime, "tls: invalid server_name extension");
      }
      parsed.sni_offset = offset + name_offset;  // relative to body start
    } else if (type == k_ext_ech) {
      parsed.ech = true;
    }
    offset += length;
  }
  if (offset != extensions_end) {
    return fail(Err::runtime, "tls: trailing bytes in the extensions block");
  }
  return parsed;
}

}  // namespace kestrel::l7
