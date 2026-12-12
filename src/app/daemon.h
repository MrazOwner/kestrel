#pragma once

#include <cstddef>
#include <string>

#include "configs/cfg_compile.h"

namespace kestrel::app {

struct DaemonOptions {
  // Empty means capture is off.
  std::string capture_path;
  std::size_t capture_ring{256};
  bool capture_only_decisions{false};
  bool flush_conntrack{false};
};

// Foreground daemon: binds both nfqueue queues, installs the nftables table,
// runs the poll loop (queue, signals, control socket) and cleans up on SIGTERM.
[[nodiscard]] int run_daemon(const cfg::CompiledConfig& compiled,
                             const DaemonOptions& options = {});

}  // namespace kestrel::app
