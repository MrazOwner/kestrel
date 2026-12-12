#include "l7/l7.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <span>
#include "util/str.h"

namespace kestrel::l7 {

namespace {

constexpr std::size_t k_http_header_limit = 8192;

std::string_view as_view(std::span<const std::uint8_t> data) {
  return {reinterpret_cast<const char*>(data.data()), data.size()};
}

}  // namespace

std::optional<HttpHost> parse_http_host(std::span<const std::uint8_t> payload) {
  const std::string_view text = as_view(payload);
  const std::size_t limit = std::min(text.size(), k_http_header_limit);
  const std::string_view view = text.substr(0, limit);

  const std::size_t header_end = view.find("\r\n\r\n");
  if (header_end == std::string_view::npos) {
    return std::nullopt;
  }

  std::size_t line_start = view.find("\r\n");
  if (line_start == std::string_view::npos) {
    return std::nullopt;
  }
  line_start += 2;

  while (line_start < header_end) {
    std::size_t line_end = view.find("\r\n", line_start);
    if (line_end == std::string_view::npos || line_end > header_end) {
      line_end = header_end;
    }
    const std::string_view line = view.substr(line_start, line_end - line_start);
    const std::size_t colon = line.find(':');
    if (colon != std::string_view::npos) {
      const std::string_view name = str::trim(line.substr(0, colon));
      if (str::iequals(name, "host")) {
        HttpHost host;
        host.host = std::string(str::trim(line.substr(colon + 1)));
        // Offset of the trimmed value inside the whole payload.
        std::size_t value_start = line_start + colon + 1;
        while (value_start < view.size() &&
               (view[value_start] == ' ' || view[value_start] == '\t')) {
          ++value_start;
        }
        host.offset = value_start;
        return host;
      }
    }
    line_start = line_end + 2;
  }
  return std::nullopt;
}

}  // namespace kestrel::l7
