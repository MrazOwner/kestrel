#pragma once

#include <cstdint>

namespace kestrel::app {

// Bit positions from linux/capability.h, repeated here so the checks are
// self-documenting and do not drag a kernel header into every include.
inline constexpr unsigned k_cap_net_admin = 12;
inline constexpr unsigned k_cap_net_raw = 13;

// Effective capability set of the current process (from /proc/self/status).
[[nodiscard]] std::uint64_t effective_capabilities();

[[nodiscard]] bool has_capability(std::uint64_t capabilities, unsigned bit);

[[nodiscard]] bool has_net_admin();
[[nodiscard]] bool has_net_raw();

// Both capabilities are required to install nftables rules, bind nfqueue and
// emit raw packets.
[[nodiscard]] bool has_required_capabilities();

}  // namespace kestrel::app
