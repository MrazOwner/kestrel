#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kestrel::cfg {

struct NetRange {
  std::array<std::uint8_t, 16> address{};
  std::uint8_t prefix{0};
  bool ipv6{false};
};

// Networks grouped by prefix length: a lookup masks the packet address for each
// distinct prefix and binary-searches that group. No allocation at packet time.
struct PrefixGroup {
  std::uint8_t prefix{0};
  bool ipv6{false};
  std::vector<std::array<std::uint8_t, 16>> masked;
};

// Exact or parent-domain match against a sorted domain list. O(labels * log N),
// no allocations: host suffixes are views, not substrings.
[[nodiscard]] bool domain_matches(const std::vector<std::string>& sorted_domains,
                                  std::string_view host);

// Wildcard patterns ("*.youtube.com", "rr*.googlevideo.com"): '*' matches any
// sequence, comparison is case-insensitive.
[[nodiscard]] bool glob_matches(const std::vector<std::string>& globs, std::string_view host);

[[nodiscard]] bool net_matches(const std::vector<PrefixGroup>& groups,
                               std::span<const std::uint8_t> address, bool ipv6);

}  // namespace kestrel::cfg
