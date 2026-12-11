#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "crypto/sha256.h"

namespace kestrel::crypto {

using HkdfKey = std::array<std::uint8_t, k_sha256_len>;

// RFC 5869 HKDF-Extract: PRK = HMAC(salt, ikm). Empty salt is allowed.
[[nodiscard]] HkdfKey hkdf_extract(std::span<const std::uint8_t> salt,
                                   std::span<const std::uint8_t> ikm);

// RFC 5869 HKDF-Expand: returns `length` bytes (<= 255*32).
[[nodiscard]] std::vector<std::uint8_t> hkdf_expand(std::span<const std::uint8_t> prk,
                                                    std::span<const std::uint8_t> info,
                                                    std::size_t length);

// TLS 1.3 HKDF-Expand-Label (RFC 8446 §7.1), used by QUIC RFC 9001.
[[nodiscard]] std::vector<std::uint8_t> hkdf_expand_label(std::span<const std::uint8_t> secret,
                                                          std::string_view label,
                                                          std::span<const std::uint8_t> context,
                                                          std::size_t length);

}  // namespace kestrel::crypto
