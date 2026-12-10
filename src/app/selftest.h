#pragma once

#include "configs/cfg_model.h"

namespace kestrel::app {

// Validates the configuration and parses the generated nftables ruleset with a
// dry run. Requires no privileges: nothing is committed to the kernel.
[[nodiscard]] int run_selftest(const cfg::Config& config);

}  // namespace kestrel::app
