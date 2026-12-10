#pragma once

#include <cstdint>
#include <vector>

#include "configs/cfg_model.h"
#include "engine/engine_flow.h"
#include "engine/engine_match.h"
#include "engine/engine_plan.h"
#include "engine/engine_shield.h"
#include "packets/pkt.h"

namespace kestrel::engine {

enum class Verdict : std::uint8_t { accept = 0, drop = 1, hold = 2 };

struct PipelineOptions {
  // Holding costs latency, so the wait is short; a real ClientHello arrives
  // within a few segments back-to-back.
  std::uint64_t hold_timeout_ms{200};
  std::uint64_t flow_ttl_ms{60'000};
  // False when the raw emitter is unavailable: the pipeline then never plans
  // mutations and everything is passed through.
  bool desync_enabled{true};
};

struct PipelineStats {
  std::uint64_t packets{0};
  std::uint64_t held{0};
  std::uint64_t released{0};
  std::uint64_t hello_ok{0};
  std::uint64_t hello_malformed{0};
  std::uint64_t hold_timeouts{0};
  std::uint64_t gap_aborts{0};
  std::uint64_t strategies_matched{0};
  std::uint64_t flows_created{0};
  std::uint64_t split_plans{0};
  std::uint64_t plan_failures{0};
  std::uint64_t fakes_armed{0};
  std::uint64_t fake_leaks{0};
  std::uint64_t shield_drops{0};
};

// Phase 3 decision path: classify the first payload of an outgoing TCP flow,
// reassemble a split ClientHello (HOLD + release), pick a strategy by SNI and
// host patterns. It never modifies packets: decisions are ACCEPT or HOLD.
class Pipeline {
 public:
  explicit Pipeline(const cfg::Config& config, PipelineOptions options = {});

  [[nodiscard]] Verdict on_packet(const pkt::PktView& view, std::uint32_t id, bool egress);

  // Releases flows whose HOLD deadline passed; call periodically from the loop.
  void expire(std::uint64_t now_ms);

  // Moves out nfqueue ids that must now be accepted.
  [[nodiscard]] std::vector<std::uint32_t> take_releases();

  // Moves out plans built since the last call (the executor sends emissions,
  // then applies drop/accept verdicts to the listed ids).
  [[nodiscard]] std::vector<PendingPlan> take_plans();

  // Releases everything (shutdown or fatal error).
  void release_all();

  [[nodiscard]] const PipelineStats& stats() const {
    return stats_;
  }
  [[nodiscard]] std::size_t flow_count() const {
    return flows_.size();
  }

 private:
  void decide(FlowState& flow, std::uint16_t dport);
  void release_flow(FlowState& flow);
  void abort_flow(FlowState& flow);

  const cfg::Config& config_;
  PipelineOptions options_;
  FlowTable flows_;
  Shield shield_;
  std::vector<std::uint32_t> releases_;
  std::vector<PendingPlan> plans_;
  PipelineStats stats_;
  std::uint64_t last_expire_ms_{0};
};

}  // namespace kestrel::engine
