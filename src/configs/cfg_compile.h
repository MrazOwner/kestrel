#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "configs/cfg_model.h"
#include "util/result.h"

namespace kestrel::cfg {

struct CompiledConfig {
  Config cfg;
  std::uint64_t hash{0};
};

// Validates the configuration and returns an immutable compiled form.
// All validation errors carry a precise field path, e.g.
// "strategies[0].steps[1].at: required for 'split'".
[[nodiscard]] Result<CompiledConfig> compile(const Config& config);

[[nodiscard]] std::uint64_t hash_bytes(std::string_view data);

}  // namespace kestrel::cfg
