#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace kestrel::bytes {

// All arithmetic is done in wider unsigned types: integer promotion of
// uint8_t/uint16_t operands to int is a classic source of sign/width bugs in
// packet code, and clang-tidy rightly flags it.

[[nodiscard]] inline std::uint16_t load_be16(const std::uint8_t* p) noexcept {
  const std::uint32_t high = static_cast<std::uint32_t>(p[0]) << 8u;
  const std::uint32_t low = static_cast<std::uint32_t>(p[1]);
  return static_cast<std::uint16_t>(high | low);
}

[[nodiscard]] inline std::uint32_t load_be32(const std::uint8_t* p) noexcept {
  const std::uint32_t b0 = static_cast<std::uint32_t>(p[0]) << 24u;
  const std::uint32_t b1 = static_cast<std::uint32_t>(p[1]) << 16u;
  const std::uint32_t b2 = static_cast<std::uint32_t>(p[2]) << 8u;
  const std::uint32_t b3 = static_cast<std::uint32_t>(p[3]);
  return b0 | b1 | b2 | b3;
}

inline void store_be16(std::uint8_t* p, std::uint16_t value) noexcept {
  const std::uint32_t wide = value;
  p[0] = static_cast<std::uint8_t>(wide >> 8u);
  p[1] = static_cast<std::uint8_t>(wide);
}

inline void store_be32(std::uint8_t* p, std::uint32_t value) noexcept {
  p[0] = static_cast<std::uint8_t>(value >> 24u);
  p[1] = static_cast<std::uint8_t>((value >> 16u) & 0xFFu);
  p[2] = static_cast<std::uint8_t>((value >> 8u) & 0xFFu);
  p[3] = static_cast<std::uint8_t>(value & 0xFFu);
}

// Bounds-checked reads. Return false when the span is too short.
[[nodiscard]] inline bool get_be16(std::span<const std::uint8_t> data, std::size_t offset,
                                   std::uint16_t& out) noexcept {
  if (offset + 2 > data.size()) {
    return false;
  }
  out = load_be16(data.data() + offset);
  return true;
}

[[nodiscard]] inline bool get_be32(std::span<const std::uint8_t> data, std::size_t offset,
                                   std::uint32_t& out) noexcept {
  if (offset + 4 > data.size()) {
    return false;
  }
  out = load_be32(data.data() + offset);
  return true;
}

}  // namespace kestrel::bytes
