#pragma once

#include <cstddef>
#include <string>

#include "configs/cfg_model.h"

namespace kestrel::app {

struct RunOptions {
  std::string capture_path;
  std::size_t capture_ring{256};
  bool capture_only_decisions{false};
  bool flush_conntrack{false};
};

// Phase 0 entry point of `kestrel run`. Compiles the configuration and either
// reports it (--dry-run) or refuses with "not implemented" until the nfqueue
// backend lands in phase 1.
[[nodiscard]] int run(const cfg::Config& config, bool dry_run, const RunOptions& options = {});

}  // namespace kestrel::app
