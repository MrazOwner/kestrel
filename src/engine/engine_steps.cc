#include "engine/engine_steps.h"

#include <cstddef>
#include <optional>
#include <string>

#include "split/split.h"
#include "util/str.h"

namespace kestrel::engine {

bool build_split_plan(const cfg::Strategy& strategy, const pkt::PktView& first_packet,
                      std::optional<std::size_t> sni_offset, PendingPlan& plan) {
  if (!first_packet.has_l4() || first_packet.payload_len == 0) {
    plan.reason = "first packet has no payload";
    return false;
  }

  bool ignored_other_steps = false;
  for (const cfg::Step& step : strategy.steps) {
    if (step.kind == cfg::StepKind::fake || step.kind == cfg::StepKind::ttl) {
      ignored_other_steps = true;
      continue;
    }
    if (step.kind != cfg::StepKind::split && step.kind != cfg::StepKind::disorder) {
      continue;
    }

    const auto offset = split::resolve_position(step.at, sni_offset, first_packet.payload_len);
    if (!offset.has_value()) {
      plan.reason = "split position '" + step.at + "' does not resolve";
      return false;
    }
    const split::Order order =
        step.kind == cfg::StepKind::disorder ? split::Order::disorder : split::Order::forward;
    const auto split_plan = split::plan_tcp_split(first_packet, *offset, order);
    if (!split_plan) {
      plan.reason = split_plan.error().message;
      return false;
    }

    plan.emissions.clear();
    plan.emissions.reserve(split_plan->emissions.size());
    for (const split::Emission& emission : split_plan->emissions) {
      plan.emissions.push_back(Emission{emission.bytes});
    }
    plan.reason = std::string(split::to_string(order)) + "@" + str::from_u64(*offset) +
                  " parts=" + str::from_u64(plan.emissions.size());
    if (ignored_other_steps) {
      plan.reason += " (fake/ttl steps skipped in phase 4a)";
    }
    return true;
  }

  plan.reason = "strategy has no split/disorder step";
  return false;
}

}  // namespace kestrel::engine
