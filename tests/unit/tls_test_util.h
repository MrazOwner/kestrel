#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

// Builds structurally valid TLS ClientHello records for tests. The bytes are
// not a real handshake (no real random/keys), but the record and handshake
// framing is exactly what the parser must understand.

namespace kestrel::testutil {

[[nodiscard]] inline std::vector<std::uint8_t> build_client_hello(std::string_view server_name,
                                                                  std::size_t padding = 0,
                                                                  bool ech = false) {
  std::vector<std::uint8_t> extensions;

  const auto append_u16 = [](std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 8u));
    out.push_back(static_cast<std::uint8_t>(value & 0xFFu));
  };
  const auto append_u24 = [](std::vector<std::uint8_t>& out, std::size_t value) {
    out.push_back(static_cast<std::uint8_t>((value >> 16u) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((value >> 8u) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>(value & 0xFFu));
  };

  // SNI extension (type 0).
  if (!server_name.empty()) {
    std::vector<std::uint8_t> name{server_name.begin(), server_name.end()};
    std::vector<std::uint8_t> list;
    list.push_back(0);  // host_name
    append_u16(list, static_cast<std::uint16_t>(name.size()));
    list.insert(list.end(), name.begin(), name.end());

    append_u16(extensions, 0);
    append_u16(extensions, static_cast<std::uint16_t>(list.size() + 2));
    append_u16(extensions, static_cast<std::uint16_t>(list.size()));
    extensions.insert(extensions.end(), list.begin(), list.end());
  }

  // ECH extension (type 0xfe0d) with an opaque body.
  if (ech) {
    append_u16(extensions, 0xFE0D);
    append_u16(extensions, 4);
    extensions.insert(extensions.end(), {0, 1, 2, 3});
  }

  // Padding extension (type 21) to reach the requested record size.
  if (padding > 0) {
    append_u16(extensions, 21);
    append_u16(extensions, static_cast<std::uint16_t>(padding));
    extensions.insert(extensions.end(), padding, 0);
  }

  std::vector<std::uint8_t> body;
  body.push_back(0x03);  // legacy_version
  body.push_back(0x03);
  body.insert(body.end(), 32, 0x5A);  // random
  body.push_back(0);                  // session id length
  append_u16(body, 4);                // cipher suites length
  append_u16(body, 0x1301);
  append_u16(body, 0x1302);
  body.push_back(1);  // compression methods length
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

}  // namespace kestrel::testutil
