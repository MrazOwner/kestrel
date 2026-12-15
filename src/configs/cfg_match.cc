#include "configs/cfg_match.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kestrel::cfg {

namespace {

std::string lower_copy(std::string_view text) {
  std::string out(text);
  for (char& symbol : out) {
    if (symbol >= 'A' && symbol <= 'Z') {
      symbol = static_cast<char>(symbol - 'A' + 'a');
    }
  }
  return out;
}

std::array<std::uint8_t, 16> mask_address(std::span<const std::uint8_t> address,
                                          std::uint8_t prefix, bool ipv6) {
  std::array<std::uint8_t, 16> masked{};
  for (std::size_t i = 0; i < 16; ++i) {
    masked[i] = i < address.size() ? address[i] : 0;
  }
  const std::size_t full = prefix / 8u;
  const std::size_t bits = prefix % 8u;
  if (!ipv6) {
    // IPv4 addresses occupy the last four bytes, matching MatchInput layout.
    for (std::size_t j = 0; j < 4; ++j) {
      const std::size_t i = 12 + j;
      if (j > full) {
        masked[i] = 0;
      } else if (j == full && bits != 0) {
        const auto mask = static_cast<std::uint8_t>(0xFFu << (8u - bits));
        masked[i] = static_cast<std::uint8_t>(masked[i] & mask);
      }
    }
    return masked;
  }
  for (std::size_t i = 0; i < 16; ++i) {
    if (i > full) {
      masked[i] = 0;
    } else if (i == full && bits != 0) {
      const auto mask = static_cast<std::uint8_t>(0xFFu << (8u - bits));
      masked[i] = static_cast<std::uint8_t>(masked[i] & mask);
    }
  }
  return masked;
}

}  // namespace

bool domain_matches(const std::vector<std::string>& sorted_domains, std::string_view host) {
  if (host.empty() || sorted_domains.empty()) {
    return false;
  }
  const std::string lowered = lower_copy(host);
  std::string_view suffix = lowered;
  for (;;) {
    if (std::binary_search(sorted_domains.begin(), sorted_domains.end(), suffix)) {
      return true;
    }
    const std::size_t dot = suffix.find('.');
    if (dot == std::string_view::npos) {
      return false;
    }
    suffix.remove_prefix(dot + 1);
  }
}

namespace {

bool glob_impl(std::string_view pattern, std::string_view text) {
  std::size_t p = 0;
  std::size_t t = 0;
  std::size_t star = std::string_view::npos;
  std::size_t match = 0;
  while (t < text.size()) {
    if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == text[t])) {
      ++p;
      ++t;
    } else if (p < pattern.size() && pattern[p] == '*') {
      star = p++;
      match = t;
    } else if (star != std::string_view::npos) {
      p = star + 1;
      t = ++match;
    } else {
      return false;
    }
  }
  while (p < pattern.size() && pattern[p] == '*') {
    ++p;
  }
  return p == pattern.size();
}

}  // namespace

bool glob_matches(const std::vector<std::string>& globs, std::string_view host) {
  if (host.empty()) {
    return false;
  }
  const std::string lowered = lower_copy(host);
  for (const std::string& pattern : globs) {
    if (glob_impl(pattern, lowered)) {
      return true;
    }
  }
  return false;
}

bool net_matches(const std::vector<PrefixGroup>& groups, std::span<const std::uint8_t> address,
                 bool ipv6) {
  if (address.size() < 16) {
    return false;
  }
  for (const PrefixGroup& group : groups) {
    if (group.ipv6 != ipv6 || group.masked.empty()) {
      continue;
    }
    const auto masked = mask_address(address, group.prefix, group.ipv6);
    if (std::binary_search(group.masked.begin(), group.masked.end(), masked)) {
      return true;
    }
  }
  return false;
}

}  // namespace kestrel::cfg
