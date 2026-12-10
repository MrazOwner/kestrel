#pragma once

#include "configs/cfg_model.h"

namespace kestrel::app {

// Foreground daemon: binds both nfqueue queues, installs the nftables table,
// runs the poll loop and cleans up on SIGTERM. Phase 1 is pass-through; the
// engine will decide verdicts from phase 3 on.
[[nodiscard]] int run_daemon(const cfg::Config& config);

}  // namespace kestrel::app
