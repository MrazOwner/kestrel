#pragma once

#include "configs/cfg_compile.h"

namespace kestrel::windows {

// Minimal Windows data path for the same engine as Linux.
//
// WinDivert intercepts outbound/inbound IP packets at the network layer, the
// shared engine::Pipeline builds the same plans as on Linux, and the backend
// re-injects accepted packets or drops them after the planned emissions are
// sent. No nftables, NFQUEUE or raw sockets are involved.
//
// Requires administrator rights and WinDivert.dll/.sys next to the executable.
// Returns an exit code: 0 ok, 2 no privileges, 75 runtime error.
[[nodiscard]] int run_intercept(const cfg::CompiledConfig& compiled);

}  // namespace kestrel::windows
