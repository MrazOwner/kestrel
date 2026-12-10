#pragma once

#include <cstdint>
#include <string>

#include "configs/cfg_model.h"

namespace kestrel::nfq {

// Mark bit set on packets emitted by Kestrel itself (raw injections). Such
// packets must never be queued again: the mark-exemption rule is the first rule
// in the egress chain, which also prevents an endless requeue loop.
inline constexpr std::uint32_t k_fake_mark = 0x40000000u;

// Egress chain runs after source NAT (srcnat priority is 100): raw injections
// must leave with the same NATed source address as the original connection.
inline constexpr int k_egress_priority = 101;
inline constexpr int k_ingress_priority = -300;  // raw, before conntrack

// Renders the full ruleset as an nftables script. It is applied as a single
// transaction: either the whole table is installed or nothing changes.
[[nodiscard]] std::string render_ruleset(const cfg::Config& config);

// Idempotent removal of our table (`destroy` succeeds even when it is absent).
[[nodiscard]] std::string render_destroy(const std::string& table);

}  // namespace kestrel::nfq
