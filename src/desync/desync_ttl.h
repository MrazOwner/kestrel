#pragma once

#include <cstdint>

#include "packets/pkt.h"
#include "split/split.h"
#include "util/result.h"

namespace kestrel::desync {

// Hop limit used for fake packets: 0 means "inherit the global default"; the
// result is always clamped into 1..32 so a fake can neither loop nor outlive a
// short path by accident.
[[nodiscard]] std::uint8_t resolve_fake_ttl(std::uint8_t requested, std::uint8_t fallback);

// 'ttl' step: rewrites the hop limit of the real packet (no fake) and lets the
// caller drop the original, so the server sees only the rewritten copy.
[[nodiscard]] Result<split::Plan> plan_ttl_rewrite(const pkt::PktView& view, std::uint8_t ttl);

}  // namespace kestrel::desync
