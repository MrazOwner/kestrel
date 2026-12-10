#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace kestrel::str {

[[nodiscard]] std::string_view trim(std::string_view text);

[[nodiscard]] std::vector<std::string> split(std::string_view text, char separator);

[[nodiscard]] std::string join(const std::vector<std::string>& parts, std::string_view separator);

[[nodiscard]] std::string to_lower(std::string_view text);

[[nodiscard]] bool iequals(std::string_view lhs, std::string_view rhs);

// Strict numeric parsers: reject empty input, sign characters and trailing garbage.
[[nodiscard]] std::optional<std::uint64_t> parse_u64(std::string_view text);
[[nodiscard]] std::optional<std::uint16_t> parse_u16(std::string_view text);
[[nodiscard]] std::optional<bool> parse_bool(std::string_view text);

[[nodiscard]] std::string from_u64(std::uint64_t value);

// Parses hex bytes with optional whitespace between pairs ("45 00 ff" or
// "4500ff"). Returns nullopt on odd length or invalid digits. Used by
// `kestrel explain --hex` and fixtures.
[[nodiscard]] std::optional<std::vector<std::uint8_t>> parse_hex(std::string_view text);

}  // namespace kestrel::str
