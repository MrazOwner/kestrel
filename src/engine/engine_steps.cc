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

  bool ignored_fake_ttl = false;
  for (const cfg::Step& step : strategy.steps) {
    if (step.kind == cfg::StepKind::fake || step.kind == cfg::StepKind::ttl) {
      ignored_fake_ttl = true;
      continue;
    }

    split::Technique technique = split::Technique::tcp_split;
    split::Order order = split::Order::forward;
    switch (step.kind) {
      case cfg::StepKind::split:
        technique = split::Technique::tcp_split;
        break;
      case cfg::StepKind::disorder:
        technique = split::Technique::tcp_disorder;
        order = split::Order::disorder;
        break;
      case cfg::StepKind::ipfrag:
        technique = split::Technique::ip_fragments;
        break;
      default:
        continue;  // drop/accept are terminal flow decisions, not structural
    }

    const auto offset = split::resolve_position(step.at, sni_offset, first_packet.payload_len);
    if (!offset.has_value()) {
      plan.reason = "split position '" + step.at + "' does not resolve";
      return false;
    }

    const auto split_plan = split::plan(first_packet, technique, *offset, order);
    if (!split_plan) {
      plan.reason = split_plan.error().message;
      return false;
    }

    plan.emissions.clear();
    plan.emissions.reserve(split_plan->emissions.size());
    for (const split::Emission& emission : split_plan->emissions) {
      plan.emissions.push_back(Emission{emission.bytes});
    }
    plan.reason = std::string(split::to_string(technique)) + "@" + str::from_u64(*offset) +
                  " parts=" + str::from_u64(plan.emissions.size());
    if (ignored_fake_ttl) {
      plan.reason += " (fake/ttl steps handled by fake_guard)";
    }
    return true;
  }

  plan.reason = "strategy has no structural step";
  return false;
}

}  // namespace kestrel::engine
