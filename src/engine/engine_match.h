#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

#include "configs/cfg_model.h"
#include "l7/l7.h"

namespace kestrel::engine {

struct MatchInput {
  std::uint16_t dport{0};
  l7::Proto proto{l7::Proto::unknown};
  std::string_view host;  // empty when unknown
  bool ech{false};
  // Destination address (IPv4 packed into the last 4 bytes) for IP/CIDR lists.
  std::array<std::uint8_t, 16> dst{};
  bool dst_ipv6{false};
};

// Returns the index of the first matching strategy, or nullopt.
[[nodiscard]] std::optional<std::size_t> match_strategy(const cfg::Config& config,
                                                        const MatchInput& input);

// "example.com" matches "example.com" and "cdn.example.com"; comparison is
// case-insensitive. An empty pattern matches any host.
[[nodiscard]] bool host_matches(std::string_view pattern, std::string_view host);

}  // namespace kestrel::engine
