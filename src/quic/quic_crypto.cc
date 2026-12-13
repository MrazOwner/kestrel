#include "quic/quic_crypto.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "crypto/aes_gcm.h"
#include "crypto/hkdf.h"
#include "crypto/sha256.h"
#include "quic/quic.h"
#include "quic/quic_client_hello.h"
#include "util/bytes.h"
#include "util/rand.h"

namespace kestrel::quic {

namespace {

// RFC 9001 §5.2: initial_salt for QUIC v1.
constexpr std::array<std::uint8_t, 20> k_initial_salt = {0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34,
                                                         0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
                                                         0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};

constexpr std::size_t k_crypto_frame = 0x06;
constexpr std::size_t k_client_hello = 1;

std::array<std::uint8_t, 16> to_array16(const std::vector<std::uint8_t>& value) {
  std::array<std::uint8_t, 16> out{};
  std::copy(value.begin(), value.begin() + std::min<std::size_t>(value.size(), 16), out.begin());
  return out;
}

std::array<std::uint8_t, 12> to_array12(const std::vector<std::uint8_t>& value) {
  std::array<std::uint8_t, 12> out{};
  std::copy(value.begin(), value.begin() + std::min<std::size_t>(value.size(), 12), out.begin());
  return out;
}

std::size_t quic_varint_size(std::uint64_t value) {
  if (value < 0x40) {
    return 1;
  }
  if (value < 0x4000) {
    return 2;
  }
  if (value < 0x40000000) {
    return 4;
  }
  return 8;
}

// Minimal QUIC varint writer (1/2/4 bytes).
void append_varint(std::vector<std::uint8_t>& out, std::uint64_t value) {
  if (value < 0x40) {
    out.push_back(static_cast<std::uint8_t>(value));
  } else if (value < 0x4000) {
    out.push_back(static_cast<std::uint8_t>(0x40u | ((value >> 8u) & 0x3Fu)));
    out.push_back(static_cast<std::uint8_t>(value & 0xFFu));
  } else if (value < 0x40000000) {
    out.push_back(static_cast<std::uint8_t>(0x80u | ((value >> 24u) & 0x3Fu)));
    out.push_back(static_cast<std::uint8_t>((value >> 16u) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((value >> 8u) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>(value & 0xFFu));
  } else {
    out.push_back(static_cast<std::uint8_t>(0xC0u | ((value >> 56u) & 0x3Fu)));
    for (int i = 6; i >= 0; --i) {
      out.push_back(static_cast<std::uint8_t>((value >> (i * 8u)) & 0xFFu));
    }
  }
}

bool read_varint(std::span<const std::uint8_t> data, std::size_t& offset, std::uint64_t& value) {
  if (offset >= data.size()) {
    return false;
  }
  const std::uint8_t prefix = static_cast<std::uint8_t>(data[offset] >> 6u);
  const std::size_t length = static_cast<std::size_t>(1) << prefix;
  if (offset + length > data.size()) {
    return false;
  }
  std::uint64_t parsed = data[offset] & 0x3Fu;
  for (std::size_t i = 1; i < length; ++i) {
    parsed = (parsed << 8u) | data[offset + i];
  }
  offset += length;
  value = parsed;
  return true;
}

}  // namespace

Result<InitialKeys> derive_client_keys(std::span<const std::uint8_t> dcid) {
  if (dcid.empty()) {
    return fail(Err::runtime, "quic: empty DCID");
  }
  const auto initial_secret = crypto::hkdf_extract(k_initial_salt, dcid);
  const auto client_secret =
      crypto::hkdf_expand_label(initial_secret, "client in", {}, crypto::k_sha256_len);
  InitialKeys keys;
  keys.key = to_array16(crypto::hkdf_expand_label(client_secret, "quic key", {}, 16));
  keys.iv = to_array12(crypto::hkdf_expand_label(client_secret, "quic iv", {}, 12));
  keys.hp = to_array16(crypto::hkdf_expand_label(client_secret, "quic hp", {}, 16));
  return keys;
}

Result<std::vector<std::uint8_t>> decrypt_initial(std::span<const std::uint8_t> datagram) {
  const auto initial = parse_initial(datagram);
  if (!initial) {
    return std::unexpected(initial.error());
  }
  const auto keys = derive_client_keys(initial->dcid);
  if (!keys) {
    return std::unexpected(keys.error());
  }
  if (datagram.size() < initial->header_len + 4 + 16) {
    return fail(Err::runtime, "quic: Initial too short for header protection");
  }
  const std::size_t pn_offset = initial->header_len;
  const crypto::Aes128 hp =
      crypto::aes128_init(std::span<const std::uint8_t, 16>(keys->hp.data(), 16));
  const std::span<const std::uint8_t, 16> sample(datagram.data() + pn_offset + 4, 16);
  std::array<std::uint8_t, 16> mask{};
  crypto::aes128_ecb_block(hp, sample, mask);

  std::vector<std::uint8_t> header(datagram.begin(),
                                   datagram.begin() + static_cast<std::ptrdiff_t>(pn_offset));
  const std::uint8_t first = static_cast<std::uint8_t>(datagram[0] ^ (mask[0] & 0x0Fu));
  const std::size_t pn_len = static_cast<std::size_t>(first & 0x03u) + 1;
  if (pn_offset + pn_len + 16 > datagram.size()) {
    return fail(Err::runtime, "quic: truncated Initial");
  }
  std::array<std::uint8_t, 4> pn{};
  for (std::size_t i = 0; i < pn_len; ++i) {
    pn[i] = static_cast<std::uint8_t>(datagram[pn_offset + i] ^ mask[1 + i]);
  }
  header[0] = first;
  header.insert(header.end(), pn.begin(), pn.begin() + static_cast<std::ptrdiff_t>(pn_len));

  const std::size_t ciphertext_len = initial->payload_len - pn_len - 16;
  const std::size_t ciphertext_offset = pn_offset + pn_len;
  const std::span<const std::uint8_t> ciphertext(datagram.data() + ciphertext_offset,
                                                 ciphertext_len);
  const std::span<const std::uint8_t, 16> tag(datagram.data() + ciphertext_offset + ciphertext_len,
                                              16);

  std::array<std::uint8_t, 12> nonce = keys->iv;
  for (std::size_t i = 0; i < pn_len; ++i) {
    nonce[12 - pn_len + i] = static_cast<std::uint8_t>(nonce[12 - pn_len + i] ^ pn[i]);
  }
  const crypto::Aes128 aes =
      crypto::aes128_init(std::span<const std::uint8_t, 16>(keys->key.data(), 16));
  std::vector<std::uint8_t> plaintext;
  if (!crypto::gcm_decrypt(aes, std::span<const std::uint8_t, 12>(nonce.data(), 12), header,
                           ciphertext, tag, plaintext)) {
    return fail(Err::runtime, "quic: Initial authentication failed");
  }
  return plaintext;
}

Result<l7::ClientHelloBody> extract_client_hello(std::span<const std::uint8_t> datagram) {
  const auto plaintext = decrypt_initial(datagram);
  if (!plaintext) {
    return std::unexpected(plaintext.error());
  }
  std::vector<std::uint8_t> handshake;
  std::size_t offset = 0;
  while (offset < plaintext->size()) {
    const std::uint8_t type = (*plaintext)[offset];
    if (type == 0x00) {  // PADDING
      ++offset;
      continue;
    }
    ++offset;
    std::uint64_t frame_offset = 0;
    std::uint64_t frame_len = 0;
    if (type != k_crypto_frame || !read_varint(*plaintext, offset, frame_offset) ||
        !read_varint(*plaintext, offset, frame_len) || offset + frame_len > plaintext->size()) {
      return fail(Err::runtime, "quic: unsupported frame in the Initial");
    }
    if (frame_offset == handshake.size()) {
      handshake.insert(handshake.end(), plaintext->begin() + static_cast<std::ptrdiff_t>(offset),
                       plaintext->begin() + static_cast<std::ptrdiff_t>(offset + frame_len));
    } else if (frame_offset != 0 || handshake.empty()) {
      return fail(Err::runtime, "quic: non-contiguous CRYPTO frames are unsupported");
    }
    offset += static_cast<std::size_t>(frame_len);
  }
  if (handshake.size() < 4 || handshake[0] != k_client_hello) {
    return fail(Err::runtime, "quic: CRYPTO data is not a ClientHello");
  }
  const std::size_t body_len = (static_cast<std::size_t>(handshake[1]) << 16u) |
                               (static_cast<std::size_t>(handshake[2]) << 8u) | handshake[3];
  if (4 + body_len > handshake.size()) {
    return fail(Err::runtime, "quic: truncated ClientHello");
  }
  return l7::parse_client_hello_body(std::span<const std::uint8_t>(handshake.data() + 4, body_len));
}

Result<std::string> extract_client_sni(std::span<const std::uint8_t> datagram) {
  const auto hello = extract_client_hello(datagram);
  if (!hello) {
    return std::unexpected(hello.error());
  }
  return hello->sni;
}

Result<std::vector<std::uint8_t>> build_fake_initial(std::string_view sni, std::size_t min_datagram,
                                                     std::string_view alpn) {
  constexpr std::size_t dcid_len = 8;
  constexpr std::size_t scid_len = 0;
  constexpr std::size_t pn_len = 4;
  constexpr std::size_t tag_len = 16;

  std::array<std::uint8_t, dcid_len> dcid{};
  rand::fill(dcid);

  const auto built = build_client_hello(sni, ClientHelloOptions{alpn});
  if (!built) {
    return std::unexpected(built.error());
  }
  const std::vector<std::uint8_t>& handshake = *built;

  std::vector<std::uint8_t> plaintext;
  plaintext.push_back(static_cast<std::uint8_t>(k_crypto_frame));
  append_varint(plaintext, 0);  // crypto offset
  append_varint(plaintext, handshake.size());
  plaintext.insert(plaintext.end(), handshake.begin(), handshake.end());

  std::vector<std::uint8_t> header;
  header.push_back(static_cast<std::uint8_t>(0xC0u | (pn_len - 1)));  // Initial, pn_len=4
  header.insert(header.end(), {0, 0, 0, 1});                          // version 1
  header.push_back(static_cast<std::uint8_t>(dcid_len));
  header.insert(header.end(), dcid.begin(), dcid.end());
  header.push_back(static_cast<std::uint8_t>(scid_len));  // no SCID in the first Initial
  header.push_back(0);                                    // token length

  // Length varint covers packet number + ciphertext + tag. The varint size
  // itself depends on the payload, so pad iteratively until the whole datagram
  // reaches min_datagram exactly (real clients use 1200-byte Initials).
  const std::size_t min_total = std::max<std::size_t>(min_datagram, 1200);
  std::size_t payload_len = 0;
  for (int attempt = 0; attempt < 3; ++attempt) {
    payload_len = pn_len + plaintext.size() + tag_len;
    const std::size_t total = header.size() + quic_varint_size(payload_len) + payload_len;
    if (total >= min_total) {
      break;
    }
    plaintext.insert(plaintext.end(), min_total - total, 0x00);  // PADDING frames
  }
  payload_len = pn_len + plaintext.size() + tag_len;
  if (header.size() + quic_varint_size(payload_len) + payload_len > min_total) {
    return fail(Err::runtime, "quic: ClientHello does not fit the Initial datagram");
  }
  append_varint(header, payload_len);
  const std::size_t pn_offset = header.size();
  std::array<std::uint8_t, pn_len> pn = {0, 0, 0, 1};
  rand::fill(std::span<std::uint8_t>(pn.data(), pn.size()));
  header.insert(header.end(), pn.begin(), pn.end());

  const auto keys = derive_client_keys(dcid);
  if (!keys) {
    return std::unexpected(keys.error());
  }
  std::array<std::uint8_t, 12> nonce = keys->iv;
  for (std::size_t i = 0; i < pn_len; ++i) {
    nonce[12 - pn_len + i] = static_cast<std::uint8_t>(nonce[12 - pn_len + i] ^ pn[i]);
  }
  const crypto::Aes128 aes =
      crypto::aes128_init(std::span<const std::uint8_t, 16>(keys->key.data(), 16));
  std::vector<std::uint8_t> ciphertext;
  std::array<std::uint8_t, 16> tag{};
  crypto::gcm_encrypt(aes, std::span<const std::uint8_t, 12>(nonce.data(), 12), header, plaintext,
                      ciphertext, tag);

  std::vector<std::uint8_t> datagram = header;
  datagram.insert(datagram.end(), ciphertext.begin(), ciphertext.end());
  datagram.insert(datagram.end(), tag.begin(), tag.end());

  // Header protection (RFC 9001 §5.4), applied to first byte and packet number.
  const crypto::Aes128 hp =
      crypto::aes128_init(std::span<const std::uint8_t, 16>(keys->hp.data(), 16));
  const std::span<const std::uint8_t, 16> sample(datagram.data() + pn_offset + 4, 16);
  std::array<std::uint8_t, 16> mask{};
  crypto::aes128_ecb_block(hp, sample, mask);
  datagram[0] = static_cast<std::uint8_t>(datagram[0] ^ (mask[0] & 0x0Fu));
  for (std::size_t i = 0; i < pn_len; ++i) {
    datagram[pn_offset + i] = static_cast<std::uint8_t>(datagram[pn_offset + i] ^ mask[1 + i]);
  }
  return datagram;
}

}  // namespace kestrel::quic
