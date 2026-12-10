#include "engine/engine_steps.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "desync/desync_dup.h"
#include "desync/desync_seqovl.h"
#include "desync/desync_ttl.h"
#include "split/split.h"
#include "util/str.h"

namespace kestrel::engine {

namespace {

bool from_split_plan(const split::Plan& source, PendingPlan& plan) {
  plan.emissions.clear();
  plan.emissions.reserve(source.emissions.size());
  for (const split::Emission& emission : source.emissions) {
    plan.emissions.push_back(Emission{emission.bytes});
  }
  return true;
}

}  // namespace

bool build_plan(const std::vector<cfg::Step>& steps, const pkt::PktView& first_packet,
                std::optional<std::size_t> sni_offset, std::uint8_t default_ttl,
                PendingPlan& plan) {
  if (!first_packet.has_l4() || first_packet.payload_len == 0) {
    plan.reason = "first packet has no payload";
    return false;
  }

  for (const cfg::Step& step : steps) {
    if (step.kind == cfg::StepKind::fake) {
      continue;  // fake emission is added by the pipeline before this plan
    }

    split::Plan built;
    switch (step.kind) {
      case cfg::StepKind::split:
      case cfg::StepKind::disorder:
      case cfg::StepKind::ipfrag: {
        split::Technique technique = split::Technique::tcp_split;
        split::Order order = split::Order::forward;
        if (step.kind == cfg::StepKind::disorder) {
          technique = split::Technique::tcp_disorder;
          order = split::Order::disorder;
        } else if (step.kind == cfg::StepKind::ipfrag) {
          technique = split::Technique::ip_fragments;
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
        built = *split_plan;
        plan.reason = std::string(split::to_string(technique)) + "@" + str::from_u64(*offset) +
                      " parts=" + str::from_u64(built.emissions.size());
        break;
      }
      case cfg::StepKind::ttl: {
        const std::uint8_t ttl =
            step.fake_ttl == 0 ? default_ttl : desync::resolve_fake_ttl(step.fake_ttl, default_ttl);
        const auto rewrite = desync::plan_ttl_rewrite(first_packet, ttl);
        if (!rewrite) {
          plan.reason = rewrite.error().message;
          return false;
        }
        built = *rewrite;
        plan.reason = "ttl=" + str::from_u64(ttl);
        break;
      }
      case cfg::StepKind::dup: {
        const unsigned count = step.repeats == 0 ? 2u : step.repeats;
        const auto dup = desync::plan_dup(first_packet, count);
        if (!dup) {
          plan.reason = dup.error().message;
          return false;
        }
        built = *dup;
        plan.reason = "dup=" + str::from_u64(count) + " (count-1 copies with ttl=1)";
        break;
      }
      case cfg::StepKind::seqovl: {
        std::vector<std::uint8_t> pattern;
        if (!step.pattern.empty()) {
          const auto parsed = str::parse_hex(step.pattern);
          if (!parsed.has_value()) {
            plan.reason = "seqovl: invalid pattern hex";
            return false;
          }
          pattern = *parsed;
        }
        const auto seqovl = desync::plan_seqovl(first_packet, step.overlap, pattern);
        if (!seqovl) {
          plan.reason = seqovl.error().message;
          return false;
        }
        built = *seqovl;
        plan.reason = "seqovl=" + str::from_u64(step.overlap) +
                      " parts=" + str::from_u64(built.emissions.size());
        break;
      }
      default:
        continue;  // drop/accept are terminal flow decisions, not structural
    }

    return from_split_plan(built, plan);
  }

  plan.reason = "strategy has no structural step";
  return false;
}

}  // namespace kestrel::engine
