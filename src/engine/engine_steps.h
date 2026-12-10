#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "configs/cfg_model.h"
#include "engine/engine_plan.h"
#include "packets/pkt.h"

namespace kestrel::engine {

// Turns the structural steps of a strategy (split/disorder) into a plan for the
// first packet of a flow. Phase 4a honours the first structural step only;
// fake/ttl steps are recorded in `plan.reason` as not yet implemented.
[[nodiscard]] bool build_plan(const std::vector<cfg::Step>& steps, const pkt::PktView& first_packet,
                              std::optional<std::size_t> sni_offset, std::uint8_t default_ttl,
                              PendingPlan& plan);

}  // namespace kestrel::engine
