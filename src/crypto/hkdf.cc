#include "crypto/hkdf.h"
#include <array>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace kestrel::crypto {

HkdfKey hkdf_extract(std::span<const std::uint8_t> salt, std::span<const std::uint8_t> ikm) {
  static const std::array<std::uint8_t, 0> k_empty{};
  const auto prk = hmac_sha256(salt.empty() ? std::span<const std::uint8_t>(k_empty) : salt, ikm);
  HkdfKey key{};
  for (std::size_t i = 0; i < key.size(); ++i) {
    key[i] = prk[i];
  }
  return key;
}

std::vector<std::uint8_t> hkdf_expand(std::span<const std::uint8_t> prk,
                                      std::span<const std::uint8_t> info, std::size_t length) {
  std::vector<std::uint8_t> out;
  out.reserve(length);
  std::vector<std::uint8_t> previous;
  std::uint8_t counter = 1;
  while (out.size() < length) {
    std::vector<std::uint8_t> block(previous.begin(), previous.end());
    block.insert(block.end(), info.begin(), info.end());
    block.push_back(counter);
    const auto digest = hmac_sha256(prk, block);
    const std::size_t take = std::min(length - out.size(), digest.size());
    out.insert(out.end(), digest.begin(), digest.begin() + static_cast<std::ptrdiff_t>(take));
    previous.assign(digest.begin(), digest.end());
    ++counter;
  }
  return out;
}

std::vector<std::uint8_t> hkdf_expand_label(std::span<const std::uint8_t> secret,
                                            std::string_view label,
                                            std::span<const std::uint8_t> context,
                                            std::size_t length) {
  // struct { uint16 length; opaque label<7..255>; opaque context<0..255>; }
  constexpr std::string_view k_prefix = "tls13 ";
  std::vector<std::uint8_t> info;
  info.push_back(static_cast<std::uint8_t>((length >> 8u) & 0xFFu));
  info.push_back(static_cast<std::uint8_t>(length & 0xFFu));
  info.push_back(static_cast<std::uint8_t>(k_prefix.size() + label.size()));
  info.insert(info.end(), k_prefix.begin(), k_prefix.end());
  info.insert(info.end(), label.begin(), label.end());
  info.push_back(static_cast<std::uint8_t>(context.size()));
  info.insert(info.end(), context.begin(), context.end());
  return hkdf_expand(secret, info, length);
}

}  // namespace kestrel::crypto
