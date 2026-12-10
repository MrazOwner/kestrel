#include "desync/desync_blob.h"

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

#include "util/rand.h"

namespace kestrel::desync {

namespace {

void append_u16(std::vector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>(value >> 8u));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFu));
}

void append_u24(std::vector<std::uint8_t>& out, std::size_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 16u) & 0xFFu));
  out.push_back(static_cast<std::uint8_t>((value >> 8u) & 0xFFu));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFu));
}

}  // namespace

std::vector<std::uint8_t> tls_client_hello(std::string_view server_name) {
  std::vector<std::uint8_t> extensions;

  if (!server_name.empty()) {
    std::vector<std::uint8_t> name(server_name.begin(), server_name.end());
    std::vector<std::uint8_t> list;
    list.push_back(0);  // host_name
    append_u16(list, static_cast<std::uint16_t>(name.size()));
    list.insert(list.end(), name.begin(), name.end());

    append_u16(extensions, 0);  // server_name
    append_u16(extensions, static_cast<std::uint16_t>(list.size() + 2));
    append_u16(extensions, static_cast<std::uint16_t>(list.size()));
    extensions.insert(extensions.end(), list.begin(), list.end());
  }

  // GREASE-like and supported-groups placeholders: plausible structure is
  // enough for DPI, and traffic to the real server never uses this blob.
  append_u16(extensions, 0x002B);  // supported_versions
  append_u16(extensions, 3);
  extensions.insert(extensions.end(), {2, 0x03, 0x04});

  std::vector<std::uint8_t> body;
  body.push_back(0x03);  // legacy_version TLS 1.2
  body.push_back(0x03);
  std::uint8_t random_bytes[32] = {};
  rand::fill(random_bytes);
  body.insert(body.end(), random_bytes, random_bytes + sizeof(random_bytes));
  body.push_back(0);    // session id length
  append_u16(body, 4);  // cipher suites
  append_u16(body, 0x1301);
  append_u16(body, 0x1302);
  body.push_back(1);  // compression methods
  body.push_back(0);  // null compression
  append_u16(body, static_cast<std::uint16_t>(extensions.size()));
  body.insert(body.end(), extensions.begin(), extensions.end());

  std::vector<std::uint8_t> record;
  record.push_back(22);  // handshake
  record.push_back(0x03);
  record.push_back(0x01);
  append_u16(record, static_cast<std::uint16_t>(4 + body.size()));
  record.push_back(1);  // client_hello
  append_u24(record, body.size());
  record.insert(record.end(), body.begin(), body.end());
  return record;
}

}  // namespace kestrel::desync
