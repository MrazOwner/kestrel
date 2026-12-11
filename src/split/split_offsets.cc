#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "split/split.h"
#include "util/str.h"

namespace kestrel::split {

namespace {

std::optional<std::int64_t> parse_delta(std::string_view text) {
  if (text.empty()) {
    return 0;
  }
  bool negative = false;
  if (text.front() == '+' || text.front() == '-') {
    negative = text.front() == '-';
    text.remove_prefix(1);
  }
  const auto value = str::parse_u64(text);
  if (!value.has_value() || *value > 1'000'000u) {
    return std::nullopt;
  }
  const auto delta = static_cast<std::int64_t>(*value);
  return negative ? -delta : delta;
}

std::optional<std::size_t> resolve_marker(std::string_view spec, std::string_view marker,
                                          std::optional<std::size_t> sni_offset,
                                          std::size_t payload_len, std::size_t base,
                                          std::size_t /*sni_len*/) {
  const std::string_view suffix = spec.substr(marker.size());
  const auto delta = parse_delta(suffix);
  if (!delta.has_value() || !sni_offset.has_value()) {
    return std::nullopt;
  }
  const auto computed =
      static_cast<std::int64_t>(*sni_offset) + static_cast<std::int64_t>(base) + *delta;
  if (computed <= 0) {
    return std::nullopt;
  }
  const auto offset = static_cast<std::size_t>(computed);
  if (offset >= payload_len) {
    return std::nullopt;
  }
  return offset;
}

}  // namespace

std::optional<std::size_t> resolve_position(std::string_view spec,
                                            std::optional<std::size_t> sni_offset,
                                            std::size_t payload_len, std::size_t sni_len) {
  const std::string_view text = str::trim(spec);
  if (text.empty()) {
    return std::nullopt;
  }

  if (text.rfind("abs:", 0) == 0) {
    const auto value = str::parse_u64(text.substr(4));
    if (!value.has_value() || *value == 0 || *value >= payload_len) {
      return std::nullopt;
    }
    return static_cast<std::size_t>(*value);
  }
  if (text == "sni" || text == "host") {
    return resolve_marker(text, text, sni_offset, payload_len, 0, sni_len);
  }
  if (text.rfind("sni_mid", 0) == 0) {
    return resolve_marker(text, "sni_mid", sni_offset, payload_len, sni_len / 2u, sni_len);
  }
  if (text.rfind("host_mid", 0) == 0) {
    return resolve_marker(text, "host_mid", sni_offset, payload_len, sni_len / 2u, sni_len);
  }
  if (text.rfind("sni", 0) == 0) {
    return resolve_marker(text, "sni", sni_offset, payload_len, 0, sni_len);
  }
  if (text.rfind("host", 0) == 0) {
    return resolve_marker(text, "host", sni_offset, payload_len, 0, sni_len);
  }
  return std::nullopt;
}

}  // namespace kestrel::split
