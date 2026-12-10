#pragma once

#include "configs/cfg_model.h"

namespace kestrel::app {

// Phase 0 entry point of `kestrel run`. Compiles the configuration and either
// reports it (--dry-run) or refuses with "not implemented" until the nfqueue
// backend lands in phase 1.
[[nodiscard]] int run(const cfg::Config& config, bool dry_run);

}  // namespace kestrel::app
