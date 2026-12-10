#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace kestrel::bytes {

[[nodiscard]] inline std::uint16_t load_be16(const std::uint8_t* p) noexcept {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) | p[1]);
}

[[nodiscard]] inline std::uint32_t load_be32(const std::uint8_t* p) noexcept {
  return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

inline void store_be16(std::uint8_t* p, std::uint16_t v) noexcept {
  p[0] = static_cast<std::uint8_t>(v >> 8);
  p[1] = static_cast<std::uint8_t>(v);
}

inline void store_be32(std::uint8_t* p, std::uint32_t v) noexcept {
  p[0] = static_cast<std::uint8_t>(v >> 24);
  p[1] = static_cast<std::uint8_t>(v >> 16);
  p[2] = static_cast<std::uint8_t>(v >> 8);
  p[3] = static_cast<std::uint8_t>(v);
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
