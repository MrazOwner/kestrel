#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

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

// Finds the start/length of the second-level domain label inside a hostname,
// e.g. "www.youtube.com" -> "youtube", "a.example.co.uk" -> "example".
struct SldLabel {
  std::size_t offset{0};
  std::size_t length{0};
};

std::optional<SldLabel> find_sld(std::string_view host) {
  if (!host.empty() && host.back() == '.') {
    host.remove_suffix(1);
  }
  if (host.empty()) {
    return std::nullopt;
  }
  std::vector<std::pair<std::size_t, std::size_t>> labels;  // offset, length
  std::size_t start = 0;
  while (start <= host.size()) {
    const std::size_t dot = host.find('.', start);
    const std::size_t end = dot == std::string_view::npos ? host.size() : dot;
    if (end > start) {
      labels.emplace_back(start, end - start);
    }
    if (dot == std::string_view::npos) {
      break;
    }
    start = dot + 1;
  }
  if (labels.size() < 2) {
    // A single-label host: treat it as the SLD itself.
    if (labels.size() == 1) {
      return SldLabel{labels[0].first, labels[0].second};
    }
    return std::nullopt;
  }
  // Multi-part public suffixes like co.uk / com.au / co.jp.
  static constexpr std::array<std::string_view, 9> k_second_level = {
      "co", "com", "net", "org", "gov", "ac", "edu", "or", "ne"};
  std::size_t index = labels.size() - 2;
  if (labels.size() >= 3) {
    const std::string_view second_last(host.data() + labels[labels.size() - 2].first,
                                       labels[labels.size() - 2].second);
    if (std::find(k_second_level.begin(), k_second_level.end(), second_last) !=
        k_second_level.end()) {
      index = labels.size() - 3;
    }
  }
  return SldLabel{labels[index].first, labels[index].second};
}

}  // namespace

std::optional<std::size_t> resolve_position(std::string_view spec,
                                            std::optional<std::size_t> sni_offset,
                                            std::size_t payload_len, std::size_t sni_len,
                                            std::string_view host) {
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
  if (text.rfind("midsld", 0) == 0 || text.rfind("sld", 0) == 0) {
    const auto label = find_sld(host);
    if (!label.has_value() || !sni_offset.has_value()) {
      return std::nullopt;
    }
    const bool mid = text.rfind("midsld", 0) == 0;
    const std::string_view marker = mid ? "midsld" : "sld";
    const std::size_t base = label->offset + (mid ? label->length / 2u : 0u);
    return resolve_marker(text, marker, sni_offset, payload_len, base, sni_len);
  }
  if (text.rfind("endhost", 0) == 0) {
    return resolve_marker(text, "endhost", sni_offset, payload_len, sni_len, sni_len);
  }
  return std::nullopt;
}

}  // namespace kestrel::split
