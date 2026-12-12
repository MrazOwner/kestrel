#include "log/log_level.h"

#include <array>

#include <optional>
#include <string>
#include <string_view>
#include "util/str.h"

namespace kestrel::log {

namespace {

constexpr std::array<std::string_view, k_level_count> k_names = {"ERR", "WRN", "INF", "DBG", "TRC"};
constexpr std::array<std::string_view, k_level_count> k_json_names = {"err", "warn", "info",
                                                                      "debug", "trace"};

}  // namespace

std::string_view to_string(Level level) {
  return k_names[static_cast<std::uint8_t>(level)];
}

std::string_view to_json(Level level) {
  return k_json_names[static_cast<std::uint8_t>(level)];
}

std::optional<Level> parse_level(std::string_view text) {
  const std::string lowered = str::to_lower(str::trim(text));
  for (std::uint8_t i = 0; i < k_level_count; ++i) {
    if (lowered == k_json_names[i]) {
      return static_cast<Level>(i);
    }
  }
  return std::nullopt;
}

}  // namespace kestrel::log
