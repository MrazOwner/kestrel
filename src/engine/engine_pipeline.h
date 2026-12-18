#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <unordered_map>
#include <vector>

#include <string>
#include <string_view>
#include "configs/cfg_compile.h"
#include "configs/cfg_model.h"
#include "engine/engine_auto_ttl.h"
#include "engine/engine_explain.h"
#include "engine/engine_fallback.h"
#include "engine/engine_flow.h"
#include "engine/engine_plan.h"
#include "engine/engine_shield.h"
#include "engine/engine_stats.h"
#include "engine/engine_strategy.h"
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

// Phase 5 decision path: classify, reassemble a split ClientHello (HOLD), pick a
// strategy via the compiled profile and per-host fallback, build a DROP+RAW plan
// and record an explanation for every decision.
class Pipeline {
 public:
  explicit Pipeline(const cfg::CompiledConfig& compiled, PipelineOptions options = {});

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

  // Returns the replaced packet bytes for an accepted packet, if the pipeline
  // rewrote it (TCP seq/ack translation). The executor must apply NF_ACCEPT
  // with these bytes instead of the original packet.
  [[nodiscard]] std::optional<std::vector<std::uint8_t>> take_replacement(std::uint32_t id);

  // Moves out client-side flow keys that just started tlsrec translation. The
  // daemon registers them in the nftables set used to scope inbound ACK
  // translation to these flows only.
  [[nodiscard]] std::vector<pkt::FlowKey> take_tlsrec_flows();

  [[nodiscard]] const Stats& stats() const {
    return stats_;
  }
  [[nodiscard]] std::size_t flow_count() const {
    return flows_.size();
  }
  [[nodiscard]] std::optional<Explanation> last_explanation() const {
    return explain_.last();
  }
  [[nodiscard]] std::vector<Explanation> recent_explanations(std::size_t limit) const {
    return explain_.recent(limit);
  }

 private:
  void decide(FlowState& flow, const MatchInput& input);
  void release_flow(FlowState& flow);
  void abort_flow(FlowState& flow);
  void record(Reason reason, const pkt::FlowKey* key, const FlowState* flow, std::string detail,
              std::size_t emissions = 0);
  void record_udp(Reason reason, const CompiledStrategy& strategy, std::string_view host,
                  std::string detail, std::size_t emissions);
  [[nodiscard]] FlowState* find_flow_by_inbound(const pkt::PktView& view) const;
  [[nodiscard]] MatchInput make_match_input(const pkt::PktView& view, std::uint16_t dport,
                                            l7::Proto proto, bool ech) const;

  const cfg::CompiledConfig* compiled_{nullptr};
  const cfg::Config* config_{nullptr};
  PipelineOptions options_;
  std::optional<Profile> profile_;
  FlowTable flows_;
  Shield shield_;
  AutoTtl auto_ttl_;
  Fallback fallback_;
  ExplainLog explain_;
  std::unordered_map<std::uint32_t, std::vector<std::uint8_t>> replacements_;
  std::vector<pkt::FlowKey> tlsrec_flows_;
  std::vector<std::uint32_t> releases_;
  std::vector<PendingPlan> plans_;
  Stats stats_;
  std::uint64_t last_expire_ms_{0};
};

}  // namespace kestrel::engine
