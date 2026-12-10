#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "configs/cfg_match.h"
#include "configs/cfg_model.h"
#include "util/result.h"

namespace kestrel::cfg {

// A compiled [lists] entry: domains are sorted/lowercased for binary search,
// networks are parsed into prefix ranges. No allocation happens at packet time.
struct CompiledList {
  std::string name;
  std::vector<std::string> domains;
  std::vector<PrefixGroup> nets;
};

// Per-strategy matcher: direct hosts plus every referenced list.
struct CompiledStrategyMatch {
  std::vector<std::string> domains;
  std::vector<std::string> globs;
  std::vector<PrefixGroup> nets;
  // True when the strategy matches any host/network (fallback strategy).
  bool fallback{false};
};

struct CompiledConfig {
  Config cfg;
  std::uint64_t hash{0};
  std::vector<CompiledList> lists;
  std::vector<CompiledStrategyMatch> strategies;
};

// Validates the configuration and returns an immutable compiled form.
// All validation errors carry a precise field path, e.g.
// "strategies[0].steps[1].at: required for 'split'".
[[nodiscard]] Result<CompiledConfig> compile(const Config& config);

[[nodiscard]] std::uint64_t hash_bytes(std::string_view data);

}  // namespace kestrel::cfg
