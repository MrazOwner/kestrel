#include "l7/l7_tls_build.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>
#include <vector>

#include <utility>
#include "util/bytes.h"
#include "util/rand.h"

namespace kestrel::l7 {

namespace {

constexpr std::size_t k_record_header = 5;
constexpr std::size_t k_handshake_header = 4;
constexpr std::uint8_t k_handshake_client_hello = 1;
constexpr std::uint16_t k_ext_server_name = 0;
constexpr std::size_t k_max_record = 18432;

struct Layout {
  std::size_t record_total{0};
  std::size_t random_offset{0};
  std::size_t session_id_offset{0};
  std::size_t session_id_len{0};
  std::size_t ext_block_len_offset{0};
  std::size_t ext_type_offset{0};  // start of the server_name extension header
  std::size_t sni_name_offset{0};
  std::size_t sni_name_len{0};
  std::size_t handshake_len_offset{6};  // 3-byte handshake length at record+1
  bool has_sni{false};
};

Result<Layout> parse_layout(std::span<const std::uint8_t> stream) {
  if (stream.size() < k_record_header + k_handshake_header + 2) {
    return fail(Err::runtime, "tls_build: stream is too short");
  }
  if (stream[0] != 22 || stream[1] != 3) {
    return fail(Err::runtime, "tls_build: not a TLS handshake record");
  }
  const std::size_t record_len = bytes::load_be16(stream.data() + 3);
  if (record_len < k_handshake_header + 2 || record_len > k_max_record) {
    return fail(Err::runtime, "tls_build: invalid record length");
  }
  if (stream.size() < k_record_header + record_len) {
    return fail(Err::runtime, "tls_build: truncated record");
  }
  if (stream[k_record_header] != k_handshake_client_hello) {
    return fail(Err::runtime, "tls_build: not a ClientHello");
  }
  const std::size_t handshake_len = (static_cast<std::size_t>(stream[6]) << 16u) |
                                    (static_cast<std::size_t>(stream[7]) << 8u) | stream[8];
  if (handshake_len + k_handshake_header != record_len) {
    return fail(Err::runtime, "tls_build: handshake/record length mismatch");
  }

  Layout layout;
  layout.record_total = k_record_header + record_len;
  const std::size_t body = k_record_header + k_handshake_header;
  if (body + 2 + 32 > layout.record_total) {
    return fail(Err::runtime, "tls_build: truncated ClientHello body");
  }
  layout.random_offset = body + 2;
  std::size_t offset = body + 2 + 32;

  if (offset + 1 > layout.record_total) {
    return fail(Err::runtime, "tls_build: missing session id length");
  }
  layout.session_id_len = stream[offset];
  ++offset;
  if (layout.session_id_len > 32 || offset + layout.session_id_len > layout.record_total) {
    return fail(Err::runtime, "tls_build: invalid session id");
  }
  layout.session_id_offset = offset;
  offset += layout.session_id_len;

  if (offset + 2 > layout.record_total) {
    return fail(Err::runtime, "tls_build: missing cipher suites");
  }
  const std::size_t cipher_len = bytes::load_be16(stream.data() + offset);
  offset += 2;
  if (cipher_len == 0 || cipher_len % 2 != 0 || offset + cipher_len > layout.record_total) {
    return fail(Err::runtime, "tls_build: invalid cipher suites");
  }
  offset += cipher_len;

  if (offset + 1 > layout.record_total || offset + 1 + stream[offset] > layout.record_total) {
    return fail(Err::runtime, "tls_build: invalid compression methods");
  }
  offset += 1 + stream[offset];

  if (offset == layout.record_total) {
    return layout;  // no extensions: no SNI to replace
  }
  if (offset + 2 > layout.record_total) {
    return fail(Err::runtime, "tls_build: missing extensions length");
  }
  layout.ext_block_len_offset = offset;
  const std::size_t extensions_len = bytes::load_be16(stream.data() + offset);
  offset += 2;
  if (offset + extensions_len != layout.record_total) {
    return fail(Err::runtime, "tls_build: extensions length mismatch");
  }
  const std::size_t extensions_end = offset + extensions_len;

  while (offset + 4 <= extensions_end) {
    const std::size_t type_offset = offset;
    const std::uint16_t type = bytes::load_be16(stream.data() + offset);
    const std::size_t length = bytes::load_be16(stream.data() + offset + 2);
    offset += 4;
    if (offset + length > extensions_end) {
      return fail(Err::runtime, "tls_build: extension exceeds the block");
    }
    if (type == k_ext_server_name && length >= 5) {
      const std::size_t list_len = bytes::load_be16(stream.data() + offset);
      const std::size_t name_type = stream[offset + 2];
      const std::size_t name_len = bytes::load_be16(stream.data() + offset + 3);
      if (list_len + 2 > length || name_type != 0 || name_len + 5 > length) {
        return fail(Err::runtime, "tls_build: invalid server_name extension");
      }
      layout.has_sni = true;
      layout.ext_type_offset = type_offset;
      layout.sni_name_offset = offset + 5;
      layout.sni_name_len = name_len;
    }
    offset += length;
  }
  if (offset != extensions_end) {
    return fail(Err::runtime, "tls_build: trailing extension bytes");
  }
  return layout;
}

void append_padding(std::vector<std::uint8_t>& bytes, const Layout& layout, std::size_t pad_bytes) {
  const std::uint16_t record_len = bytes::load_be16(bytes.data() + 3);
  const std::size_t hs_len = (static_cast<std::size_t>(bytes[6]) << 16u) |
                             (static_cast<std::size_t>(bytes[7]) << 8u) | bytes[8];
  const std::uint16_t ext_len = bytes::load_be16(bytes.data() + layout.ext_block_len_offset);
  const std::size_t delta = pad_bytes + 4;
  bytes.push_back(0);
  bytes.push_back(21);  // padding extension
  bytes.push_back(static_cast<std::uint8_t>(pad_bytes >> 8u));
  bytes.push_back(static_cast<std::uint8_t>(pad_bytes & 0xFFu));
  bytes.insert(bytes.end(), pad_bytes, 0);
  bytes::store_be16(bytes.data() + layout.ext_block_len_offset,
                    static_cast<std::uint16_t>(ext_len + delta));
  bytes::store_be16(bytes.data() + 3, static_cast<std::uint16_t>(record_len + delta));
  const std::size_t new_hs = hs_len + delta;
  bytes[6] = static_cast<std::uint8_t>((new_hs >> 16u) & 0xFFu);
  bytes[7] = static_cast<std::uint8_t>((new_hs >> 8u) & 0xFFu);
  bytes[8] = static_cast<std::uint8_t>(new_hs & 0xFFu);
}

void randomize(std::vector<std::uint8_t>& bytes, std::size_t offset, std::size_t length) {
  rand::fill(std::span<std::uint8_t>(bytes.data() + offset, length));
}

}  // namespace

Result<std::vector<std::uint8_t>> build_fake_client_hello(std::span<const std::uint8_t> real_stream,
                                                          std::string_view sni, bool dupsid,
                                                          std::size_t pad_bytes) {
  const auto layout = parse_layout(real_stream);
  if (!layout) {
    return std::unexpected(layout.error());
  }
  std::vector<std::uint8_t> bytes(
      real_stream.begin(), real_stream.begin() + static_cast<std::ptrdiff_t>(layout->record_total));

  randomize(bytes, layout->random_offset, 32);
  if (!dupsid && layout->session_id_len > 0) {
    randomize(bytes, layout->session_id_offset, layout->session_id_len);
  }
  if (pad_bytes > 0) {
    if (pad_bytes > 1024 || bytes.size() + pad_bytes + 4 > k_max_record) {
      return fail(Err::runtime, "tls_build: padding does not fit the record");
    }
    append_padding(bytes, *layout, pad_bytes);
  }

  if (sni.empty()) {
    return bytes;
  }
  if (!layout->has_sni) {
    return fail(Err::runtime, "tls_build: no SNI extension to replace");
  }
  if (sni.size() > 255) {
    return fail(Err::runtime, "tls_build: SNI is longer than 255 bytes");
  }

  const auto old_len = static_cast<std::int32_t>(layout->sni_name_len);
  const auto new_len = static_cast<std::int32_t>(sni.size());
  const std::int32_t delta = new_len - old_len;
  if (layout->sni_name_len == 0) {
    return fail(Err::runtime, "tls_build: empty SNI");
  }

  const auto patch_u16 = [&bytes](std::size_t offset, std::uint16_t value) {
    bytes::store_be16(bytes.data() + offset, value);
  };

  if (delta != 0) {
    std::vector<std::uint8_t> rebuilt;
    rebuilt.reserve(bytes.size() + static_cast<std::size_t>(delta < 0 ? -delta : delta));
    rebuilt.insert(rebuilt.end(), bytes.begin(),
                   bytes.begin() + static_cast<std::ptrdiff_t>(layout->sni_name_offset));
    rebuilt.insert(rebuilt.end(), sni.begin(), sni.end());
    rebuilt.insert(
        rebuilt.end(),
        bytes.begin() + static_cast<std::ptrdiff_t>(layout->sni_name_offset + layout->sni_name_len),
        bytes.end());
    bytes = std::move(rebuilt);
  } else {
    std::memcpy(bytes.data() + layout->sni_name_offset, sni.data(), sni.size());
  }

  // Length fields that grow/shrink with the SNI value.
  const std::size_t record_len = bytes::load_be16(bytes.data() + 3);
  const std::size_t ext_len = bytes::load_be16(bytes.data() + layout->ext_type_offset + 2);
  const std::size_t list_len = bytes::load_be16(bytes.data() + layout->ext_type_offset + 4);
  const std::size_t name_len = bytes::load_be16(bytes.data() + layout->ext_type_offset + 7);
  if (record_len > k_max_record || ext_len > k_max_record || list_len > k_max_record ||
      name_len > 255) {
    return fail(Err::runtime, "tls_build: recalculated length exceeds limits");
  }
  const auto adjust = [&delta](std::size_t value) -> std::uint16_t {
    const auto adjusted = static_cast<std::int32_t>(value) + delta;
    return adjusted < 0 ? 0 : static_cast<std::uint16_t>(adjusted);
  };
  patch_u16(layout->ext_type_offset + 2, adjust(ext_len));
  patch_u16(layout->ext_type_offset + 4, adjust(list_len));
  patch_u16(layout->ext_type_offset + 7, static_cast<std::uint16_t>(sni.size()));
  patch_u16(layout->ext_block_len_offset,
            adjust(bytes::load_be16(bytes.data() + layout->ext_block_len_offset)));
  patch_u16(3, adjust(bytes::load_be16(bytes.data() + 3)));
  const std::size_t hs_len = (static_cast<std::size_t>(bytes[6]) << 16u) |
                             (static_cast<std::size_t>(bytes[7]) << 8u) | bytes[8];
  const std::int32_t adjusted_hs = static_cast<std::int32_t>(hs_len) + delta;
  if (adjusted_hs < 0) {
    return fail(Err::runtime, "tls_build: handshake length underflow");
  }
  const auto new_hs_len = static_cast<std::uint32_t>(adjusted_hs);
  bytes[6] = static_cast<std::uint8_t>((new_hs_len >> 16u) & 0xFFu);
  bytes[7] = static_cast<std::uint8_t>((new_hs_len >> 8u) & 0xFFu);
  bytes[8] = static_cast<std::uint8_t>(new_hs_len & 0xFFu);

  // Validate the result with the same parser.
  const auto check = parse_layout(std::span<const std::uint8_t>(bytes.data(), bytes.size()));
  if (!check) {
    return fail(Err::runtime, "tls_build: rebuilt ClientHello is invalid");
  }
  if (!check->has_sni || check->sni_name_len != sni.size()) {
    return fail(Err::runtime, "tls_build: SNI replacement did not validate");
  }
  return bytes;
}

}  // namespace kestrel::l7
