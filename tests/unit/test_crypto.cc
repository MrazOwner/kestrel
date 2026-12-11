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
#include "test_framework.h"

namespace {

std::vector<std::uint8_t> hex(std::string_view text) {
  std::vector<std::uint8_t> out;
  int high = -1;
  for (const char symbol : text) {
    if (symbol == ' ') {
      continue;
    }
    const int digit =
        symbol <= '9' ? static_cast<int>(symbol - '0') : static_cast<int>(symbol - 'a') + 10;
    if (high < 0) {
      high = digit;
    } else {
      out.push_back(static_cast<std::uint8_t>((static_cast<unsigned>(high) << 4u) |
                                              static_cast<unsigned>(digit)));
      high = -1;
    }
  }
  return out;
}

std::string to_hex(std::span<const std::uint8_t> bytes) {
  static constexpr char k_digits[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (const std::uint8_t byte : bytes) {
    out.push_back(k_digits[byte >> 4u]);
    out.push_back(k_digits[byte & 0x0Fu]);
  }
  return out;
}

}  // namespace

TEST(crypto_sha256_known_vectors) {
  const std::vector<std::uint8_t> abc = {'a', 'b', 'c'};
  const auto digest = kestrel::crypto::sha256(abc);
  CHECK_EQ(to_hex(digest),
           std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

  const std::vector<std::uint8_t> empty;
  CHECK_EQ(to_hex(kestrel::crypto::sha256(empty)),
           std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
}

TEST(crypto_hmac_sha256_rfc4231_case1) {
  const auto key = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
  const std::vector<std::uint8_t> data = {'H', 'i', ' ', 'T', 'h', 'e', 'r', 'e'};
  const auto mac = kestrel::crypto::hmac_sha256(key, data);
  CHECK_EQ(to_hex(mac),
           std::string("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
}

TEST(crypto_hkdf_rfc5869_case1) {
  const auto ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
  const auto salt = hex("000102030405060708090a0b0c");
  const auto info = hex("f0f1f2f3f4f5f6f7f8f9");
  const auto prk = kestrel::crypto::hkdf_extract(salt, ikm);
  CHECK_EQ(to_hex(prk),
           std::string("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"));
  const auto okm = kestrel::crypto::hkdf_expand(prk, info, 42);
  CHECK_EQ(
      to_hex(okm),
      std::string(
          "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
}

TEST(crypto_aes128_ecb_vector) {
  const auto key = hex("000102030405060708090a0b0c0d0e0f");
  const auto plaintext = hex("00112233445566778899aabbccddeeff");
  const auto aes = kestrel::crypto::aes128_init(std::span<const std::uint8_t, 16>(key.data(), 16));
  std::array<std::uint8_t, 16> output{};
  kestrel::crypto::aes128_ecb_block(aes, std::span<const std::uint8_t, 16>(plaintext.data(), 16),
                                    output);
  CHECK_EQ(to_hex(output), std::string("69c4e0d86a7b0430d8cdb78070b4c55a"));
}

TEST(crypto_aes128_gcm_nist_vectors) {
  const auto key = hex("00000000000000000000000000000000");
  const auto aes = kestrel::crypto::aes128_init(std::span<const std::uint8_t, 16>(key.data(), 16));
  const auto nonce = hex("000000000000000000000000");

  // Empty plaintext: the tag is the whole output.
  std::vector<std::uint8_t> empty_ct;
  std::array<std::uint8_t, 16> tag{};
  kestrel::crypto::gcm_encrypt(aes, std::span<const std::uint8_t, 12>(nonce.data(), 12), {}, {},
                               empty_ct, tag);
  CHECK_EQ(to_hex(tag), std::string("58e2fccefa7e3061367f1d57a4e7455a"));

  // 16 zero bytes.
  std::vector<std::uint8_t> plaintext(16, 0);
  std::vector<std::uint8_t> ciphertext;
  kestrel::crypto::gcm_encrypt(aes, std::span<const std::uint8_t, 12>(nonce.data(), 12), {},
                               plaintext, ciphertext, tag);
  CHECK_EQ(to_hex(ciphertext), std::string("0388dace60b6a392f328c2b971b2fe78"));
  CHECK_EQ(to_hex(tag), std::string("ab6e47d42cec13bdf53a67b21257bddf"));

  std::vector<std::uint8_t> roundtrip;
  CHECK(kestrel::crypto::gcm_decrypt(aes, std::span<const std::uint8_t, 12>(nonce.data(), 12), {},
                                     ciphertext, tag, roundtrip));
  CHECK(roundtrip == plaintext);
}
