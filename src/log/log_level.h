#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

namespace kestrel::log {

// Ordered from most to least severe; a configured level enables all levels <= itself.
enum class Level : std::uint8_t { err = 0, warn = 1, info = 2, debug = 3, trace = 4 };

inline constexpr std::uint8_t k_level_count = 5;

[[nodiscard]] std::string_view to_string(Level level);
[[nodiscard]] std::string_view to_json(Level level);
[[nodiscard]] std::optional<Level> parse_level(std::string_view text);

[[nodiscard]] constexpr bool is_enabled(Level configured, Level message) noexcept {
  return static_cast<std::uint8_t>(message) <= static_cast<std::uint8_t>(configured);
}

}  // namespace kestrel::log
