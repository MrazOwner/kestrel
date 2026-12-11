#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "util/result.h"

namespace kestrel::crypto {

// AES-128 block encryption (FIPS-197); GCM uses only the forward direction.
struct Aes128 {
  std::array<std::uint32_t, 44> round_keys{};
};

[[nodiscard]] Aes128 aes128_init(std::span<const std::uint8_t, 16> key);
void aes128_encrypt_block(const Aes128& aes, std::span<const std::uint8_t, 16> input,
                          std::span<std::uint8_t, 16> output);

constexpr std::size_t k_gcm_tag = 16;
constexpr std::size_t k_aes_block = 16;

// AES-128-GCM. `nonce` must be 12 bytes. Returns ciphertext and tag.
void gcm_encrypt(const Aes128& aes, std::span<const std::uint8_t, 12> nonce,
                 std::span<const std::uint8_t> aad, std::span<const std::uint8_t> plaintext,
                 std::vector<std::uint8_t>& ciphertext, std::array<std::uint8_t, k_gcm_tag>& tag);

// Verifies the tag and decrypts. Returns false on authentication failure.
[[nodiscard]] bool gcm_decrypt(const Aes128& aes, std::span<const std::uint8_t, 12> nonce,
                               std::span<const std::uint8_t> aad,
                               std::span<const std::uint8_t> ciphertext,
                               std::span<const std::uint8_t, k_gcm_tag> tag,
                               std::vector<std::uint8_t>& plaintext);

// AES-128 in ECB mode for a single block (QUIC header protection, RFC 9001 §5.4).
void aes128_ecb_block(const Aes128& aes, std::span<const std::uint8_t, 16> input,
                      std::span<std::uint8_t, 16> output);

}  // namespace kestrel::crypto
