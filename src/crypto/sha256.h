#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace kestrel::crypto {

inline constexpr std::size_t k_sha256_len = 32;
inline constexpr std::size_t k_sha256_block = 64;

using Sha256Digest = std::array<std::uint8_t, k_sha256_len>;

[[nodiscard]] Sha256Digest sha256(std::span<const std::uint8_t> data);

// HMAC-SHA256 (RFC 2104). `key` may be any length.
[[nodiscard]] Sha256Digest hmac_sha256(std::span<const std::uint8_t> key,
                                       std::span<const std::uint8_t> data);

// Constant-time comparison for tags/digests.
[[nodiscard]] bool digest_equal(std::span<const std::uint8_t> left,
                                std::span<const std::uint8_t> right);

}  // namespace kestrel::crypto
