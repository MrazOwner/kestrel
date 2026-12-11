#include "crypto/aes_gcm.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "crypto/sha256.h"

namespace kestrel::crypto {

namespace {

constexpr std::array<std::uint8_t, 256> k_sbox = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16};

constexpr std::array<std::uint8_t, 11> k_rcon = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20,
                                                 0x40, 0x80, 0x1b, 0x36, 0x6c};

std::uint8_t gmul(std::uint8_t left, std::uint8_t right) {
  std::uint8_t result = 0;
  for (int bit = 0; bit < 8; ++bit) {
    if ((right & 1u) != 0) {
      result = static_cast<std::uint8_t>(result ^ left);
    }
    const bool high = (left & 0x80u) != 0;
    left = static_cast<std::uint8_t>(left << 1u);
    if (high) {
      left = static_cast<std::uint8_t>(left ^ 0x1bu);
    }
    right = static_cast<std::uint8_t>(right >> 1u);
  }
  return result;
}

void sub_bytes(std::array<std::uint8_t, 16>& state) {
  for (auto& byte : state) {
    byte = k_sbox[byte];
  }
}

void shift_rows(std::array<std::uint8_t, 16>& state) {
  std::array<std::uint8_t, 16> out{};
  for (std::size_t row = 0; row < 4; ++row) {
    for (std::size_t col = 0; col < 4; ++col) {
      out[row + 4 * col] = state[row + 4 * ((col + row) % 4)];
    }
  }
  state = out;
}

void mix_columns(std::array<std::uint8_t, 16>& state) {
  for (std::size_t col = 0; col < 4; ++col) {
    const std::uint8_t a0 = state[4 * col];
    const std::uint8_t a1 = state[4 * col + 1];
    const std::uint8_t a2 = state[4 * col + 2];
    const std::uint8_t a3 = state[4 * col + 3];
    const auto x0 = static_cast<unsigned>(a0);
    const auto x1 = static_cast<unsigned>(a1);
    const auto x2 = static_cast<unsigned>(a2);
    const auto x3 = static_cast<unsigned>(a3);
    state[4 * col] = static_cast<std::uint8_t>(static_cast<unsigned>(gmul(a0, 2)) ^
                                               static_cast<unsigned>(gmul(a1, 3)) ^ x2 ^ x3);
    state[4 * col + 1] = static_cast<std::uint8_t>(x0 ^ static_cast<unsigned>(gmul(a1, 2)) ^
                                                   static_cast<unsigned>(gmul(a2, 3)) ^ x3);
    state[4 * col + 2] = static_cast<std::uint8_t>(x0 ^ x1 ^ static_cast<unsigned>(gmul(a2, 2)) ^
                                                   static_cast<unsigned>(gmul(a3, 3)));
    state[4 * col + 3] = static_cast<std::uint8_t>(static_cast<unsigned>(gmul(a0, 3)) ^ x1 ^ x2 ^
                                                   static_cast<unsigned>(gmul(a3, 2)));
  }
}

void add_round_key(std::array<std::uint8_t, 16>& state, const std::uint32_t* key) {
  for (std::size_t i = 0; i < 4; ++i) {
    const std::uint32_t word = key[i];
    state[i * 4] =
        static_cast<std::uint8_t>(static_cast<unsigned>(state[i * 4]) ^ ((word >> 24u) & 0xFFu));
    state[i * 4 + 1] = static_cast<std::uint8_t>(static_cast<unsigned>(state[i * 4 + 1]) ^
                                                 ((word >> 16u) & 0xFFu));
    state[i * 4 + 2] =
        static_cast<std::uint8_t>(static_cast<unsigned>(state[i * 4 + 2]) ^ ((word >> 8u) & 0xFFu));
    state[i * 4 + 3] =
        static_cast<std::uint8_t>(static_cast<unsigned>(state[i * 4 + 3]) ^ (word & 0xFFu));
  }
}

std::uint32_t rot_word(std::uint32_t word) {
  return (word << 8u) | (word >> 24u);
}

std::uint32_t sub_word(std::uint32_t word) {
  return (static_cast<std::uint32_t>(k_sbox[(word >> 24u) & 0xFFu]) << 24u) |
         (static_cast<std::uint32_t>(k_sbox[(word >> 16u) & 0xFFu]) << 16u) |
         (static_cast<std::uint32_t>(k_sbox[(word >> 8u) & 0xFFu]) << 8u) |
         static_cast<std::uint32_t>(k_sbox[word & 0xFFu]);
}

void ghash_multiply(std::array<std::uint8_t, 16>& x, const std::array<std::uint8_t, 16>& h) {
  std::array<std::uint8_t, 16> z{};
  std::array<std::uint8_t, 16> v = h;
  for (std::size_t i = 0; i < 128; ++i) {
    const std::size_t byte = i / 8;
    const unsigned bit = 7u - static_cast<unsigned>(i % 8);
    if (((static_cast<unsigned>(x[byte]) >> bit) & 1u) != 0) {
      for (std::size_t j = 0; j < 16; ++j) {
        z[j] = static_cast<std::uint8_t>(static_cast<unsigned>(z[j]) ^ v[j]);
      }
    }
    const bool lsb = (static_cast<unsigned>(v[15]) & 1u) != 0;
    for (std::size_t j = 15; j > 0; --j) {
      v[j] = static_cast<std::uint8_t>((static_cast<unsigned>(v[j]) >> 1u) |
                                       ((static_cast<unsigned>(v[j - 1]) & 1u) << 7u));
    }
    v[0] = static_cast<std::uint8_t>(static_cast<unsigned>(v[0]) >> 1u);
    if (lsb) {
      v[0] = static_cast<std::uint8_t>(static_cast<unsigned>(v[0]) ^ 0xe1u);
    }
  }
  x = z;
}

void ctr32(const Aes128& aes, std::array<std::uint8_t, 16> counter,
           std::span<const std::uint8_t> input, std::vector<std::uint8_t>& output) {
  output.resize(input.size());
  std::array<std::uint8_t, 16> stream{};
  for (std::size_t offset = 0; offset < input.size(); offset += 16) {
    aes128_ecb_block(aes, counter, stream);
    const std::size_t take = std::min<std::size_t>(16, input.size() - offset);
    for (std::size_t i = 0; i < take; ++i) {
      output[offset + i] = static_cast<std::uint8_t>(input[offset + i] ^ stream[i]);
    }
    for (std::size_t i = 15; i > 11; --i) {
      counter[i] = static_cast<std::uint8_t>(counter[i] + 1u);
      if (counter[i] != 0) {
        break;
      }
    }
  }
}

std::array<std::uint8_t, k_gcm_tag> make_tag(const Aes128& aes, std::array<std::uint8_t, 16> j0,
                                             const std::array<std::uint8_t, 16>& h,
                                             std::span<const std::uint8_t> aad,
                                             std::span<const std::uint8_t> ciphertext) {
  std::array<std::uint8_t, 16> y{};
  // GHASH with H needs the multiplier; implement inline via ghash_multiply copies.
  const auto absorb = [&y, &h](std::span<const std::uint8_t> data) {
    std::size_t offset = 0;
    while (offset < data.size()) {
      std::array<std::uint8_t, 16> block{};
      const std::size_t take = std::min<std::size_t>(16, data.size() - offset);
      for (std::size_t i = 0; i < take; ++i) {
        block[i] = data[offset + i];
      }
      for (std::size_t i = 0; i < 16; ++i) {
        y[i] = static_cast<std::uint8_t>(y[i] ^ block[i]);
      }
      ghash_multiply(y, h);
      offset += take;
    }
  };
  absorb(aad);
  absorb(ciphertext);
  std::array<std::uint8_t, 16> lengths{};
  const std::uint64_t aad_bits = static_cast<std::uint64_t>(aad.size()) * 8u;
  const std::uint64_t ct_bits = static_cast<std::uint64_t>(ciphertext.size()) * 8u;
  for (std::size_t i = 0; i < 8; ++i) {
    lengths[i] = static_cast<std::uint8_t>((aad_bits >> ((7 - i) * 8u)) & 0xFFu);
    lengths[8 + i] = static_cast<std::uint8_t>((ct_bits >> ((7 - i) * 8u)) & 0xFFu);
  }
  for (std::size_t i = 0; i < 16; ++i) {
    y[i] = static_cast<std::uint8_t>(y[i] ^ lengths[i]);
  }
  ghash_multiply(y, h);

  std::array<std::uint8_t, 16> s{};
  aes128_ecb_block(aes, j0, s);
  std::array<std::uint8_t, k_gcm_tag> tag{};
  for (std::size_t i = 0; i < tag.size(); ++i) {
    tag[i] = static_cast<std::uint8_t>(y[i] ^ s[i]);
  }
  return tag;
}

}  // namespace

Aes128 aes128_init(std::span<const std::uint8_t, 16> key) {
  Aes128 aes;
  for (std::size_t i = 0; i < 4; ++i) {
    aes.round_keys[i] = (static_cast<std::uint32_t>(key[i * 4]) << 24u) |
                        (static_cast<std::uint32_t>(key[i * 4 + 1]) << 16u) |
                        (static_cast<std::uint32_t>(key[i * 4 + 2]) << 8u) |
                        static_cast<std::uint32_t>(key[i * 4 + 3]);
  }
  for (std::size_t i = 4; i < 44; ++i) {
    std::uint32_t temp = aes.round_keys[i - 1];
    if (i % 4 == 0) {
      temp = sub_word(rot_word(temp)) ^ (static_cast<std::uint32_t>(k_rcon[i / 4 - 1]) << 24u);
    }
    aes.round_keys[i] = aes.round_keys[i - 4] ^ temp;
  }
  return aes;
}

void aes128_encrypt_block(const Aes128& aes, std::span<const std::uint8_t, 16> input,
                          std::span<std::uint8_t, 16> output) {
  std::array<std::uint8_t, 16> state{};
  for (std::size_t i = 0; i < 16; ++i) {
    state[i] = input[i];
  }
  add_round_key(state, aes.round_keys.data());
  for (std::size_t round = 1; round < 10; ++round) {
    sub_bytes(state);
    shift_rows(state);
    mix_columns(state);
    add_round_key(state, aes.round_keys.data() + round * 4);
  }
  sub_bytes(state);
  shift_rows(state);
  add_round_key(state, aes.round_keys.data() + 40);
  for (std::size_t i = 0; i < 16; ++i) {
    output[i] = state[i];
  }
}

void aes128_ecb_block(const Aes128& aes, std::span<const std::uint8_t, 16> input,
                      std::span<std::uint8_t, 16> output) {
  aes128_encrypt_block(aes, input, output);
}

void gcm_encrypt(const Aes128& aes, std::span<const std::uint8_t, 12> nonce,
                 std::span<const std::uint8_t> aad, std::span<const std::uint8_t> plaintext,
                 std::vector<std::uint8_t>& ciphertext, std::array<std::uint8_t, k_gcm_tag>& tag) {
  std::array<std::uint8_t, 16> j0{};
  for (std::size_t i = 0; i < 12; ++i) {
    j0[i] = nonce[i];
  }
  j0[15] = 1;
  std::array<std::uint8_t, 16> counter = j0;
  counter[15] = 2;
  ctr32(aes, counter, plaintext, ciphertext);

  std::array<std::uint8_t, 16> h{};
  std::array<std::uint8_t, 16> zero{};
  aes128_ecb_block(aes, zero, h);
  tag = make_tag(aes, j0, h, aad, ciphertext);
}

bool gcm_decrypt(const Aes128& aes, std::span<const std::uint8_t, 12> nonce,
                 std::span<const std::uint8_t> aad, std::span<const std::uint8_t> ciphertext,
                 std::span<const std::uint8_t, k_gcm_tag> tag,
                 std::vector<std::uint8_t>& plaintext) {
  std::array<std::uint8_t, 16> j0{};
  for (std::size_t i = 0; i < 12; ++i) {
    j0[i] = nonce[i];
  }
  j0[15] = 1;
  std::array<std::uint8_t, 16> h{};
  std::array<std::uint8_t, 16> zero{};
  aes128_ecb_block(aes, zero, h);
  const auto expected = make_tag(aes, j0, h, aad, ciphertext);
  if (!digest_equal(expected, tag)) {
    return false;
  }
  std::array<std::uint8_t, 16> counter = j0;
  counter[15] = 2;
  ctr32(aes, counter, ciphertext, plaintext);
  return true;
}

}  // namespace kestrel::crypto
