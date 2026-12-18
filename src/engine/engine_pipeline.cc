#include "engine/engine_pipeline.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <span>
#include <string_view>
#include <utility>
#include "desync/fake_guard.h"
#include "engine/engine_steps.h"
#include "engine/engine_watch.h"
#include "l7/l7.h"
#include "l7/l7_tls.h"
#include "l7/l7_udp.h"
#include "log/log.h"
#include "packets/pkt_flow.h"
#include "packets/pkt_ipv4.h"
#include "packets/pkt_ipv6.h"
#include "packets/pkt_rewrite.h"
#include "packets/pkt_tcp.h"
#include "quic/quic_crypto.h"
#include "util/checksum.h"
#include "util/str.h"
#include "util/time.h"

namespace kestrel::engine {

namespace {

bool has_terminal_block(const std::vector<cfg::Step>& steps) {
  for (const cfg::Step& step : steps) {
    if (step.kind == cfg::StepKind::drop || step.kind == cfg::StepKind::quic_block) {
      return true;
    }
  }
  return false;
}

constexpr std::uint64_t k_expire_interval_ms = 10;
// Do not keep huge GSO aggregates around: for those the split plan is skipped
// (rare: the first data packet is normally a single MSS-sized segment).
constexpr std::size_t k_max_plan_packet = std::size_t{16} * 1024;

// ICMP redirect (v4 type 5, v6 type 137) is never legitimate for our flows.
bool is_icmp_redirect(const pkt::PktView& view) {
  const std::span<const std::uint8_t> bytes = view.bytes;
  if (view.version == pkt::IpVersion::v4) {
    if (bytes.size() < 21 || bytes[9] != 1) {
      return false;
    }
    const std::size_t header_len = static_cast<std::size_t>(bytes[0] & 0x0Fu) * 4u;
    return header_len < bytes.size() && bytes[header_len] == 5;
  }
  if (bytes.size() < 41 || bytes[6] != 58) {
    return false;
  }
  return bytes[40] == 137;
}

// DPI classes adjust the strategy without touching the config:
// reassembling -> prefer tlsrec over split/disorder when possible.
std::vector<cfg::Step> effective_steps(const CompiledStrategy& strategy) {
  // Strategies are used as written. Historically dpi="reassembling" rewrote
  // split into tlsrec, but on-path tlsrec breaks TCP sequencing, so that
  // heuristic is gone; dpi classes now only affect fake fooling.
  return strategy.steps;
}

}  // namespace

Pipeline::Pipeline(const cfg::CompiledConfig& compiled, PipelineOptions options)
    : compiled_(&compiled), config_(&compiled.cfg), options_(options) {
  auto profile = Profile::compile(*compiled_);
  if (profile.has_value()) {
    profile_ = std::move(*profile);
  } else {
    log_warn(log::Sub::eng, log::Event::cfg_compile_failed,
             "cannot compile the strategy profile: " + profile.error().message);
  }
}

void Pipeline::record(Reason reason, const pkt::FlowKey* key, const FlowState* flow,
                      std::string detail, std::size_t emissions) {
  Explanation explanation;
  explanation.at_ms = time::monotonic_ms();
  explanation.reason = reason;
  if (key != nullptr) {
    explanation.flow = pkt::flow_text(*key);
  }
  if (flow != nullptr) {
    explanation.host = flow->host;
    if (flow->strategy_index.has_value() && profile_.has_value()) {
      explanation.strategy_index = *flow->strategy_index;
      const CompiledStrategy* strategy = profile_->by_index(explanation.strategy_index);
      if (strategy != nullptr) {
        explanation.strategy = strategy->name;
      }
    }
  }
  explanation.emissions = emissions;
  explanation.detail = std::move(detail);
  explain_.push(std::move(explanation));
  ++stats_.explanations;
}

MatchInput Pipeline::make_match_input(const pkt::PktView& view, std::uint16_t dport,
                                      l7::Proto proto, bool ech) const {
  MatchInput input;
  input.dport = dport;
  input.proto = proto;
  input.ech = ech;
  input.dst_ipv6 = view.version == pkt::IpVersion::v6;
  if (input.dst_ipv6) {
    const auto dst = pkt::ipv6_dst(view.bytes);
    std::copy(dst.begin(), dst.end(), input.dst.begin());
  } else {
    const auto dst = pkt::ipv4_dst(view.bytes);
    std::copy(dst.begin(), dst.end(), input.dst.begin() + 12);
  }
  return input;
}

void Pipeline::record_udp(Reason reason, const CompiledStrategy& strategy, std::string_view host,
                          std::string detail, std::size_t emissions) {
  Explanation explanation;
  explanation.at_ms = time::monotonic_ms();
  explanation.reason = reason;
  explanation.host = std::string(host);
  explanation.strategy = strategy.name;
  explanation.strategy_index = strategy.index;
  explanation.emissions = emissions;
  explanation.detail = std::move(detail);
  explain_.push(std::move(explanation));
  ++stats_.explanations;
}

FlowState* Pipeline::find_flow_by_inbound(const pkt::PktView& view) const {
  const auto inbound = pkt::flow_key(view);
  if (!inbound.has_value()) {
    return nullptr;
  }
  return const_cast<FlowTable&>(flows_).find(pkt::reversed(*inbound));
}

Verdict Pipeline::on_packet(const pkt::PktView& view, std::uint32_t id, bool egress) {
  ++stats_.packets;
  if (!egress) {
    const std::uint64_t now_ms = time::monotonic_ms();
    FlowState* flow = find_flow_by_inbound(view);

    if (view.protocol == 1 || view.protocol == 58) {
      AutoTtl::Learn learned;
      if (auto_ttl_.on_icmp(view, now_ms, &learned)) {
        ++stats_.auto_ttl_replies;
        if (learned.learned_ttl != 0) {
          ++stats_.auto_ttl_learned;
        }
        record(Reason::auto_ttl, nullptr, nullptr,
               "auto_ttl: hop=" + str::from_u64(learned.hop) + " router=" + learned.router +
                   " learned_ttl=" +
                   (learned.learned_ttl == 0 ? std::string("fallback")
                                             : str::from_u64(learned.learned_ttl)));
        return Verdict::accept;
      }
    }

    if (shield_.should_drop(view, now_ms)) {
      ++stats_.shield_drops;
      if (flow != nullptr) {
        fallback_.report_failure(flow->host, now_ms);
      }
      record(Reason::shield_drop, flow != nullptr ? &flow->key : nullptr, flow,
             "inbound RST/ICMP correlated with a fake");
      return Verdict::drop;
    }
    if (shield_.leak_detected(view)) {
      ++stats_.fake_leaks;
      if (flow != nullptr) {
        fallback_.report_failure(flow->host, now_ms);
      }
      record(Reason::fake_leak, flow != nullptr ? &flow->key : nullptr, flow,
             "inbound ACK covers the fake sequence");
      return Verdict::accept;
    }
    if (view.l4 == pkt::L4Proto::tcp) {
      const auto tcp = pkt::tcp_parse(view.l4_bytes(), view.l3_len - view.l4_offset);
      if (tcp && pkt::has_flag(tcp->flags, pkt::TcpFlag::rst) &&
          (!checksum::tcp_checksum_valid(view.bytes) || tcp->payload_len > 0)) {
        ++stats_.filtered_rst;
        record(Reason::injected_rst, flow != nullptr ? &flow->key : nullptr, flow,
               "inbound RST with an invalid checksum or payload");
        return Verdict::drop;
      }
    } else if (is_icmp_redirect(view)) {
      ++stats_.filtered_redirect;
      record(Reason::injected_redirect, nullptr, nullptr, "ICMP redirect dropped");
      return Verdict::drop;
    }

    if (flow != nullptr) {
      if (view.l4 == pkt::L4Proto::udp && flow->udp_watch) {
        flow->udp_last_ingress_ms = now_ms;
        flow->last_activity_ms = now_ms;
        ++flow->udp_ingress_packets;
        flow->udp_stall_seen = false;
      }
      if (flow->seq_translate && view.l4 == pkt::L4Proto::tcp) {
        const auto tcp = pkt::tcp_parse(view.l4_bytes(), view.l3_len - view.l4_offset);
        if (tcp && pkt::has_flag(tcp->flags, pkt::TcpFlag::ack) &&
            static_cast<std::int32_t>(tcp->ack - flow->rewrite_start_seq) > 0) {
          std::vector<std::uint8_t> modified(view.bytes.begin(), view.bytes.end());
          if (pkt::set_tcp_ack(modified, tcp->ack - flow->seq_delta).has_value() &&
              pkt::translate_tcp_sack(modified, flow->seq_delta, flow->rewrite_start_seq)
                  .has_value()) {
            replacements_[id] = std::move(modified);
            ++stats_.tlsrec_ack_rewrites;
          }
        }
      }
      const InboundSignal signal = Watch::classify(view);
      if (signal == InboundSignal::reset) {
        fallback_.report_failure(flow->host, now_ms);
        record(Reason::fallback_switch, &flow->key, flow, "inbound RST observed");
      } else if (signal == InboundSignal::data) {
        fallback_.report_success(flow->host);
      }
    }
    return Verdict::accept;
  }

  if (view.l4 == pkt::L4Proto::udp && egress) {
    if (view.payload_len == 0 || !profile_.has_value()) {
      return Verdict::accept;
    }
    const unsigned dport_high = view.bytes[view.l4_offset + 2];
    const unsigned dport_low = view.bytes[view.l4_offset + 3];
    const std::uint16_t dport = static_cast<std::uint16_t>((dport_high << 8u) | dport_low);
    l7::Proto udp_proto = l7::classify_udp(view.payload());
    if (udp_proto == l7::Proto::udp && dport == 443) {
      udp_proto = l7::Proto::quic;
    }
    MatchInput input = make_match_input(view, dport, udp_proto, false);
    // QUIC hides SNI inside the Initial, but the Initial keys are derivable from
    // the DCID: decrypt it (best effort) so domain lists work for QUIC too.
    std::string quic_sni;
    if (input.proto == l7::Proto::quic) {
      if (const auto sni = quic::extract_client_sni(view.payload()); sni.has_value()) {
        quic_sni = *sni;
        input.host = quic_sni;
      }
    }
    const std::vector<std::size_t> candidates = profile_->candidates(input);
    if (candidates.empty()) {
      return Verdict::accept;
    }
    const std::size_t chosen = fallback_.choose("", candidates, time::monotonic_ms());
    const CompiledStrategy* strategy = profile_->by_index(chosen);
    if (strategy == nullptr) {
      return Verdict::accept;
    }
    if (has_terminal_block(strategy->steps)) {
      ++stats_.blocked;
      record_udp(Reason::blocked, *strategy, quic_sni,
                 "quic-block: " + strategy->name + " drops the datagram", 0);
      return Verdict::drop;
    }
    std::vector<cfg::Step> steps = effective_steps(*strategy);
    if (!quic_sni.empty()) {
      for (cfg::Step& step : steps) {
        if (step.kind == cfg::StepKind::quic_desync && step.sni.empty()) {
          step.sni = quic_sni;
        }
      }
    }
    // udp-fake(first) / udp-morph(first): decoys are emitted only for the
    // first datagram of a UDP flow. Other steps (ipfrag, tamper, ...) still
    // apply to every packet.
    const bool has_morph = std::any_of(steps.begin(), steps.end(), [](const cfg::Step& step) {
      return step.kind == cfg::StepKind::udp_morph;
    });
    const bool first_only = std::any_of(steps.begin(), steps.end(), [](const cfg::Step& step) {
      return (step.kind == cfg::StepKind::udp_fake || step.kind == cfg::StepKind::udp_morph) &&
             step.first;
    });
    std::uint32_t morph_pulse_ms = 0;
    std::uint8_t morph_pulse_count = 0;
    for (const cfg::Step& step : steps) {
      if (step.kind == cfg::StepKind::udp_morph && step.pulse_ms != 0) {
        if (morph_pulse_ms == 0 || step.pulse_ms < morph_pulse_ms) {
          morph_pulse_ms = step.pulse_ms;
          morph_pulse_count = step.pulse_count == 0 ? 1 : step.pulse_count;
        }
      }
    }
    bool auto_ttl_enabled = false;
    std::uint8_t auto_ttl_max = 7;
    for (const cfg::Step& step : steps) {
      if (step.kind == cfg::StepKind::udp_morph && step.auto_ttl) {
        auto_ttl_enabled = true;
        auto_ttl_max = step.auto_ttl_max;
      }
    }
    const auto flow_key = pkt::flow_key(view);
    const std::uint64_t now_ms = time::monotonic_ms();
    const bool watch_voice = first_only && config_->voice_guard.enabled;
    FlowState* existing = nullptr;
    bool flow_seen = false;
    bool rearm = false;
    if ((first_only || has_morph) && flow_key.has_value()) {
      existing = flows_.find(*flow_key);
      if (existing != nullptr) {
        flow_seen = true;
        existing->last_activity_ms = now_ms;
        if (watch_voice) {
          if (!existing->udp_watch) {
            existing->udp_watch = true;
            existing->udp_first_ms = existing->udp_first_ms == 0 ? now_ms : existing->udp_first_ms;
          }
          existing->udp_last_egress_ms = now_ms;
          ++existing->udp_egress_packets;
          const cfg::VoiceGuardCfg& guard = config_->voice_guard;
          const std::uint64_t reference = existing->udp_last_ingress_ms != 0
                                              ? existing->udp_last_ingress_ms
                                              : existing->udp_first_ms;
          const bool silent = now_ms > reference && (now_ms - reference) >= guard.silence_ms;
          const bool stalled = silent && existing->udp_egress_packets >= guard.min_packets;
          if (stalled && !existing->udp_stall_seen) {
            existing->udp_stall_seen = true;
            ++stats_.voice_stalls;
          }
          const bool cooldown_ok = existing->udp_last_rearm_ms == 0 ||
                                   now_ms - existing->udp_last_rearm_ms >= guard.cooldown_ms;
          if (stalled && !existing->udp_rearm_pending && existing->udp_rearms < guard.max_rearms &&
              cooldown_ok) {
            existing->udp_rearm_pending = true;
            ++existing->udp_rearms;
            existing->udp_last_rearm_ms = now_ms;
            existing->udp_last_pulse_ms = now_ms;
            ++stats_.voice_rearms;
            rearm = true;
            record_udp(Reason::voice_rearm, *strategy, quic_sni,
                       "voice guard: outgoing UDP continues but incoming stalled; "
                       "re-arming udp-fake",
                       0);
          }
        }
      }
    }
    bool pulse_fired = false;
    if (!rearm && existing != nullptr && has_morph && morph_pulse_ms != 0 &&
        now_ms >= existing->udp_last_pulse_ms &&
        now_ms - existing->udp_last_pulse_ms >= morph_pulse_ms) {
      existing->udp_last_pulse_ms = now_ms;
      pulse_fired = true;
      ++stats_.morph_pulses;
      rearm = true;
    }
    const bool suppress_first = first_only && flow_seen && !rearm;
    const std::optional<std::uint8_t> learned_ttl =
        auto_ttl_enabled ? auto_ttl_.learned(view, now_ms) : std::nullopt;
    std::vector<AutoTtl::Probe> probes;
    if (auto_ttl_enabled && has_morph && !suppress_first) {
      (void)auto_ttl_.plan(view, now_ms, auto_ttl_max, probes);
    }
    std::uint32_t morph_cursor = existing != nullptr ? existing->udp_morph_cursor : 0;
    std::string morph_description;
    if (has_morph && !suppress_first) {
      auto resolved =
          resolve_udp_morph(steps, *config_, morph_cursor, rearm,
                            pulse_fired ? morph_pulse_count : 0, learned_ttl.value_or(0));
      steps = std::move(resolved.steps);
      morph_description = std::move(resolved.description);
    }
    if (suppress_first) {
      // First-only fakes stay off the rest of a healthy flow.
      steps.erase(std::remove_if(steps.begin(), steps.end(),
                                 [](const cfg::Step& step) {
                                   return (step.kind == cfg::StepKind::udp_fake ||
                                           step.kind == cfg::StepKind::udp_morph) &&
                                          step.first;
                                 }),
                  steps.end());
      if (steps.empty()) {
        return Verdict::accept;
      }
    }
    PendingPlan plan;
    const bool planned = build_plan(steps, view, std::nullopt, config_->fake_ttl, plan);
    if (existing != nullptr && rearm) {
      existing->udp_rearm_pending = false;
    }
    if (planned) {
      if ((first_only || has_morph) && !flow_seen && flow_key.has_value()) {
        bool created = false;
        FlowState& flow = flows_.find_or_create(*flow_key, now_ms, created);
        flow.stage = FlowStage::done;
        flow.strategy_index = strategy->index;
        flow.desync_active = false;
        flow.udp_watch = watch_voice;
        flow.udp_first_ms = now_ms;
        flow.udp_last_egress_ms = now_ms;
        flow.udp_egress_packets = 1;
        flow.udp_last_ingress_ms = 0;
        flow.udp_ingress_packets = 0;
        flow.udp_rearms = 0;
        flow.udp_last_rearm_ms = 0;
        flow.udp_rearm_pending = false;
        flow.udp_stall_seen = false;
        flow.udp_morph_cursor = morph_cursor;
        flow.udp_last_pulse_ms = now_ms;
      } else if (existing != nullptr && !suppress_first) {
        existing->udp_morph_cursor = morph_cursor;
      }
      if (!morph_description.empty()) {
        plan.reason += ", " + morph_description;
      }
      if (pulse_fired) {
        plan.reason += ", pulse";
      }
      if (!probes.empty()) {
        std::size_t emitted = 0;
        for (const AutoTtl::Probe& probe : probes) {
          const auto packet = build_udp_probe_packet(view, probe.payload, probe.ttl);
          if (packet.has_value()) {
            plan.emissions.push_back(Emission{*packet});
            ++emitted;
          }
        }
        if (emitted != 0) {
          auto_ttl_.arm(view, probes, now_ms);
          stats_.auto_ttl_probes += emitted;
          plan.reason += ", auto_ttl probes=" + str::from_u64(emitted);
        }
      }
      if (auto_ttl_enabled && !learned_ttl.has_value()) {
        ++stats_.auto_ttl_fallbacks;
      }
      plan.drop_ids.push_back(id);
      stats_.fakes_armed += plan.fakes;
      ++stats_.split_plans;
      log_debug(log::Sub::eng, log::Event::packet_trace, "udp plan ready",
                {{"reason", plan.reason}, {"emissions", str::from_u64(plan.emissions.size())}});
      record_udp(Reason::strategy_applied, *strategy, quic_sni, plan.reason, plan.emissions.size());
      plans_.push_back(std::move(plan));
      return Verdict::hold;
    }
    return Verdict::accept;
  }

  if (view.l4 == pkt::L4Proto::tcp && view.payload_len == 0 && egress) {
    const auto syn = pkt::tcp_parse(view.l4_bytes(), view.l3_len - view.l4_offset);
    if (!syn) {
      return Verdict::accept;
    }
    if (!pkt::has_flag(syn->flags, pkt::TcpFlag::syn)) {
      // Pure ACK / FIN / keepalive on a tlsrec-translated flow: the client
      // still uses its original sequence space, so shift seq by +delta.
      const auto ack_key = pkt::flow_key(view);
      if (ack_key.has_value()) {
        FlowState* flow = flows_.find(*ack_key);
        if (flow != nullptr && flow->seq_translate &&
            static_cast<std::int32_t>(syn->seq - flow->rewrite_start_seq) >= 0) {
          std::vector<std::uint8_t> modified(view.bytes.begin(), view.bytes.end());
          if (pkt::set_tcp_seq(modified, syn->seq + flow->seq_delta).has_value() &&
              pkt::recompute_checksums(modified).has_value()) {
            replacements_[id] = std::move(modified);
            ++stats_.tlsrec_seq_rewrites;
          }
        }
      }
      return Verdict::accept;
    }
    if (!profile_.has_value()) {
      return Verdict::accept;
    }
    MatchInput input = make_match_input(view, syn->dst_port, l7::Proto::unknown, false);
    const std::vector<std::size_t> candidates = profile_->candidates(input);
    if (candidates.empty()) {
      return Verdict::accept;
    }
    const std::size_t chosen = fallback_.choose("", candidates, time::monotonic_ms());
    const CompiledStrategy* strategy = profile_->by_index(chosen);
    if (strategy == nullptr) {
      return Verdict::accept;
    }
    std::vector<cfg::Step> steps = effective_steps(*strategy);
    PendingPlan plan;
    if (build_plan(steps, view, std::nullopt, config_->fake_ttl, plan)) {
      plan.drop_ids.push_back(id);
      ++stats_.split_plans;
      log_debug(log::Sub::eng, log::Event::packet_trace, "syn plan ready",
                {{"reason", plan.reason}});
      record(Reason::strategy_applied, nullptr, nullptr, plan.reason, plan.emissions.size());
      plans_.push_back(std::move(plan));
      return Verdict::hold;
    }
    return Verdict::accept;
  }

  if (view.l4 != pkt::L4Proto::tcp) {
    return Verdict::accept;
  }

  const auto tcp = pkt::tcp_parse(view.l4_bytes(), view.l3_len - view.l4_offset);
  if (!tcp) {
    return Verdict::accept;
  }
  const auto key = pkt::flow_key(view);
  if (!key.has_value()) {
    return Verdict::accept;
  }

  const std::uint64_t now_ms = time::monotonic_ms();
  bool created = false;
  FlowState& flow = flows_.find_or_create(*key, now_ms, created);
  if (created) {
    ++stats_.flows_created;
  }

  if (flow.stage == FlowStage::decided || flow.stage == FlowStage::done) {
    if (!flow.desync_active || !flow.strategy_index.has_value() || view.payload_len == 0) {
      return Verdict::accept;
    }
    const auto relative_seq = static_cast<std::int32_t>(tcp->seq - flow.desync_seq);
    const std::int32_t payload_len = static_cast<std::int32_t>(view.payload_len);
    const std::int32_t range_len = static_cast<std::int32_t>(flow.desync_len);
    const bool overlaps = relative_seq < range_len && relative_seq + payload_len > 0;
    if (flow.seq_translate && !overlaps &&
        static_cast<std::int32_t>(tcp->seq - flow.rewrite_start_seq) >= 0) {
      std::vector<std::uint8_t> modified(view.bytes.begin(), view.bytes.end());
      if (pkt::set_tcp_seq(modified, tcp->seq + flow.seq_delta).has_value() &&
          pkt::recompute_checksums(modified).has_value()) {
        replacements_[id] = std::move(modified);
        ++stats_.tlsrec_seq_rewrites;
      }
      return Verdict::accept;
    }
    if (!overlaps || !profile_.has_value()) {
      return Verdict::accept;
    }
    const CompiledStrategy* strategy = profile_->by_index(*flow.strategy_index);
    if (strategy == nullptr) {
      return Verdict::accept;
    }
    PendingPlan plan;
    if (!flow.desync_emissions.empty()) {
      plan.emissions.reserve(flow.desync_emissions.size());
      for (const std::vector<std::uint8_t>& emission : flow.desync_emissions) {
        plan.emissions.push_back(Emission{emission});
      }
      plan.drop_ids.push_back(id);
      plan.reason = "retransmit multi-split replay";
      ++stats_.split_plans;
      record(Reason::retransmit_resplit, &flow.key, &flow, plan.reason, plan.emissions.size());
      plans_.push_back(std::move(plan));
      return Verdict::hold;
    }
    const std::vector<cfg::Step> steps = effective_steps(*strategy);
    if (build_plan(steps, view, flow.sni_offset, config_->fake_ttl, plan, flow.host)) {
      plan.drop_ids.push_back(id);
      plan.reason = "retransmit " + plan.reason;
      ++stats_.split_plans;
      record(Reason::retransmit_resplit, &flow.key, &flow, plan.reason, plan.emissions.size());
      plans_.push_back(std::move(plan));
      return Verdict::hold;
    }
    return Verdict::accept;
  }

  if (flow.stage == FlowStage::fresh) {
    const auto payload = view.payload();
    const l7::Proto proto = l7::classify(payload);
    if (proto == l7::Proto::unknown) {
      flow.stage = FlowStage::done;
      record(Reason::not_handled_protocol, &flow.key, &flow, "payload is neither TLS nor HTTP");
      return Verdict::accept;
    }
    if (proto == l7::Proto::http) {
      flow.stage = FlowStage::collecting;
      if (const auto host = l7::parse_http_host(payload); host.has_value()) {
        flow.host = host->host;
        flow.sni_offset = host->offset;
        flow.tls = false;
        MatchInput input = make_match_input(view, tcp->dst_port, l7::Proto::http, false);
        input.host = flow.host;
        decide(flow, input);
      } else {
        flow.stage = FlowStage::done;
        record(Reason::hello_incomplete, &flow.key, &flow, "HTTP headers are incomplete");
      }
      return Verdict::accept;
    }
    flow.tls = true;
    flow.stage = FlowStage::collecting;
    flow.has_hold_deadline = true;
    flow.hold_deadline_ms = now_ms + options_.hold_timeout_ms;
    if (options_.desync_enabled && view.bytes.size() <= k_max_plan_packet) {
      flow.first_packet.assign(view.bytes.begin(), view.bytes.end());
      flow.first_packet_id = id;
      flow.has_first_packet = true;
    }
  }

  if (!flow.reasm.append(tcp->seq, view.payload())) {
    ++stats_.gap_aborts;
    record(Reason::gap, &flow.key, &flow, "sequence gap during reassembly");
    abort_flow(flow);
    return Verdict::accept;
  }

  const l7::ClientHello hello = l7::parse_client_hello(flow.reasm.bytes());
  if (hello.status == l7::HelloStatus::need_more) {
    if (flow.reasm.size() >= l7::Reasm::k_max_bytes) {
      ++stats_.hold_timeouts;
      record(Reason::limit_reached, &flow.key, &flow, "ClientHello exceeds the reassembly limit");
      abort_flow(flow);
      return Verdict::accept;
    }
    flow.held_ids.push_back(id);
    ++stats_.held;
    record(Reason::hello_incomplete, &flow.key, &flow,
           "got " + str::from_u64(flow.reasm.size()) + " of " + str::from_u64(hello.needed) +
               " bytes");
    return Verdict::hold;
  }

  if (hello.status == l7::HelloStatus::malformed) {
    ++stats_.hello_malformed;
    record(Reason::hello_malformed, &flow.key, &flow, "ClientHello structure is invalid");
    abort_flow(flow);
    return Verdict::accept;
  }

  ++stats_.hello_ok;
  flow.host = hello.sni;
  flow.ech = hello.ech;
  flow.sni_offset = hello.sni.empty() ? std::nullopt : std::optional<std::size_t>(hello.sni_offset);
  MatchInput tls_input = make_match_input(view, tcp->dst_port, l7::Proto::tls, flow.ech);
  tls_input.host = flow.host;
  decide(flow, tls_input);

  const bool current_is_first = flow.has_first_packet && flow.first_packet_id == id;
  if (flow.strategy_index.has_value() && profile_.has_value()) {
    const CompiledStrategy* terminal_strategy = profile_->by_index(*flow.strategy_index);
    if (terminal_strategy != nullptr) {
      for (const cfg::Step& step : effective_steps(*terminal_strategy)) {
        if (step.kind == cfg::StepKind::accept) {
          // Deliberate pass-through: no plan is expected, so this must not be
          // counted as a planning failure (the lab reads these counters).
          flow.stage = FlowStage::done;
          flow.has_hold_deadline = false;
          release_flow(flow);
          record(Reason::strategy_applied, &flow.key, &flow,
                 "accept: " + terminal_strategy->name + " passes packets through", 0);
          return Verdict::accept;
        }
      }
    }
  }
  if (flow.strategy_index.has_value() && flow.has_first_packet && profile_.has_value()) {
    const CompiledStrategy* strategy = profile_->by_index(*flow.strategy_index);
    const auto first_view = pkt::parse(
        std::span<const std::uint8_t>(flow.first_packet.data(), flow.first_packet.size()));
    std::vector<cfg::Step> steps;
    PendingPlan plan;
    if (strategy != nullptr) {
      steps = effective_steps(*strategy);
    }
    // Multi-split mode: two or more split steps, or an explicit disorder step,
    // build one plan over the whole reassembled ClientHello (as in the working
    // "multisplit + reverse" recipe), not just the first TCP segment.
    if (strategy != nullptr && first_view.has_value()) {
      std::size_t split_steps = 0;
      bool has_disorder = false;
      bool has_seqovl = false;
      bool has_multisplit = false;
      bool has_tlsrec = false;
      bool stream_compatible = true;
      for (const cfg::Step& step : steps) {
        if (step.kind == cfg::StepKind::split) {
          ++split_steps;
        } else if (step.kind == cfg::StepKind::disorder) {
          has_disorder = true;
        } else if (step.kind == cfg::StepKind::seqovl) {
          has_seqovl = true;
        } else if (step.kind == cfg::StepKind::multisplit) {
          has_multisplit = true;
        } else if (step.kind == cfg::StepKind::tlsrec) {
          has_tlsrec = true;
        } else if (step.kind != cfg::StepKind::fake) {
          // tlsrec is refused by build_stream_plan (ADR-9); anything that is not
          // split/disorder/fake keeps the strategy on the legacy path.
          stream_compatible = false;
        }
      }
      const bool multi =
          (split_steps >= 2 || has_disorder || has_seqovl || has_multisplit || has_tlsrec) &&
          stream_compatible;
      if (multi) {
        PendingPlan stream_plan;
        if (build_stream_plan(steps, *first_view, flow.reasm.bytes(), flow.sni_offset,
                              flow.host.size(), config_->fake_ttl, stream_plan, flow.host)) {
          const auto first_tcp =
              pkt::tcp_parse(first_view->l4_bytes(), first_view->l3_len - first_view->l4_offset);
          stream_plan.drop_ids = flow.held_ids;
          if (std::find(stream_plan.drop_ids.begin(), stream_plan.drop_ids.end(), id) ==
              stream_plan.drop_ids.end()) {
            stream_plan.drop_ids.push_back(id);
          }
          stream_plan.reason += " (whole ClientHello)";
          flow.held_ids.clear();
          flow.stage = FlowStage::done;
          flow.has_hold_deadline = false;
          flow.desync_active = true;
          flow.desync_seq = first_tcp.has_value() ? first_tcp->seq : tcp->seq;
          flow.desync_base_seq = flow.desync_seq;
          flow.desync_len = flow.reasm.size();
          flow.desync_emissions.clear();
          flow.desync_emissions.reserve(stream_plan.emissions.size());
          for (const Emission& emission : stream_plan.emissions) {
            flow.desync_emissions.push_back(emission.bytes);
          }
          if (stream_plan.seq_delta != 0) {
            flow.seq_translate = true;
            flow.seq_delta = stream_plan.seq_delta;
            flow.rewrite_start_seq = first_tcp.has_value() ? first_tcp->seq : tcp->seq;
            flow.rewrite_end_seq =
                flow.rewrite_start_seq + static_cast<std::uint32_t>(flow.reasm.size());
            if (!flow.tlsrec_registered && key.has_value()) {
              flow.tlsrec_registered = true;
              tlsrec_flows_.push_back(*key);
              ++stats_.tlsrec_flows;
            }
          }
          stats_.fakes_armed += stream_plan.fakes;
          ++stats_.split_plans;
          log_debug(log::Sub::eng, log::Event::packet_trace, "multi-split plan ready",
                    {{"reason", stream_plan.reason},
                     {"emissions", str::from_u64(stream_plan.emissions.size())}});
          record(Reason::strategy_applied, &flow.key, &flow, stream_plan.reason,
                 stream_plan.emissions.size());
          plans_.push_back(std::move(stream_plan));
          return Verdict::hold;
        }
        record(Reason::plan_not_built, &flow.key, &flow, stream_plan.reason);
      }
    }
    const bool legacy_plan =
        strategy != nullptr && first_view.has_value() &&
        build_plan(steps, *first_view, flow.sni_offset, config_->fake_ttl, plan, flow.host);
    std::size_t fallback_splits = 0;
    bool fallback_compatible = true;
    for (const cfg::Step& fallback_step : steps) {
      if (fallback_step.kind == cfg::StepKind::split ||
          fallback_step.kind == cfg::StepKind::multisplit) {
        ++fallback_splits;
      } else if (fallback_step.kind != cfg::StepKind::fake) {
        fallback_compatible = false;
      }
    }
    if (!legacy_plan && strategy != nullptr && first_view.has_value() && fallback_splits >= 1 &&
        fallback_compatible) {
      PendingPlan stream_fallback;
      if (build_stream_plan(steps, *first_view, flow.reasm.bytes(), flow.sni_offset,
                            flow.host.size(), config_->fake_ttl, stream_fallback, flow.host)) {
        const auto first_tcp =
            pkt::tcp_parse(first_view->l4_bytes(), first_view->l3_len - first_view->l4_offset);
        stream_fallback.drop_ids = flow.held_ids;
        if (std::find(stream_fallback.drop_ids.begin(), stream_fallback.drop_ids.end(), id) ==
            stream_fallback.drop_ids.end()) {
          stream_fallback.drop_ids.push_back(id);
        }
        stream_fallback.reason += " (stream fallback)";
        flow.held_ids.clear();
        flow.stage = FlowStage::done;
        flow.has_hold_deadline = false;
        flow.desync_active = true;
        flow.desync_seq = first_tcp.has_value() ? first_tcp->seq : tcp->seq;
        flow.desync_base_seq = flow.desync_seq;
        flow.desync_len = flow.reasm.size();
        flow.desync_emissions.clear();
        for (const Emission& emission : stream_fallback.emissions) {
          flow.desync_emissions.push_back(emission.bytes);
        }
        stats_.fakes_armed += stream_fallback.fakes;
        ++stats_.split_plans;
        log_debug(log::Sub::eng, log::Event::packet_trace, "stream fallback plan ready",
                  {{"reason", stream_fallback.reason}});
        record(Reason::strategy_applied, &flow.key, &flow, stream_fallback.reason,
               stream_fallback.emissions.size());
        plans_.push_back(std::move(stream_fallback));
        return Verdict::hold;
      }
    }
    if (legacy_plan) {
      const cfg::Step* fake_step = nullptr;
      for (const cfg::Step& step : steps) {
        if (step.kind == cfg::StepKind::fake) {
          fake_step = &step;
          break;
        }
      }
      if (fake_step != nullptr && strategy->dpi != "stateless") {
        desync::FakeParams fake_params;
        fake_params.ttl = fake_step->fake_ttl;
        for (const cfg::Fooling fooling : fake_step->fool) {
          fake_params.badsum = fake_params.badsum || fooling == cfg::Fooling::badsum;
          fake_params.badseq = fake_params.badseq || fooling == cfg::Fooling::badseq;
          fake_params.md5sig = fake_params.md5sig || fooling == cfg::Fooling::md5sig;
          fake_params.ipid = fake_params.ipid || fooling == cfg::Fooling::ipid;
          fake_params.hopbyhop = fake_params.hopbyhop || fooling == cfg::Fooling::hopbyhop;
          fake_params.hopbyhop2 = fake_params.hopbyhop2 || fooling == cfg::Fooling::hopbyhop2;
          fake_params.ts = fake_params.ts || fooling == cfg::Fooling::ts;
          fake_params.datanoack = fake_params.datanoack || fooling == cfg::Fooling::datanoack;
          fake_params.badack = fake_params.badack || fooling == cfg::Fooling::badack;
        }
        if (strategy->dpi == "checksum-aware") {
          // DPI validates checksums: replace the checksum layer with an MD5 one.
          fake_params.badsum = false;
          fake_params.md5sig = true;
        }
        fake_params.real_ch = fake_step->source == "real-ch";
        fake_params.sni = fake_step->sni;
        fake_params.dupsid = fake_step->dupsid;
        if (!fake_step->pattern.empty() && !fake_params.real_ch) {
          const auto pattern = str::parse_hex(fake_step->pattern);
          if (pattern.has_value()) {
            fake_params.pattern = *pattern;
          }
        }
        const auto fake = desync::make_fake(*first_view, fake_params, flow.host, config_->fake_ttl,
                                            flow.reasm.bytes());
        if (fake.has_value()) {
          const std::size_t copies =
              fake_step->repeats == 0 ? 1 : static_cast<std::size_t>(fake_step->repeats);
          for (std::size_t copy = 0; copy < copies; ++copy) {
            plan.emissions.insert(plan.emissions.begin(), Emission{fake->bytes});
          }
          shield_.arm(flow.key, fake->seq, fake->payload_len, now_ms);
          ++stats_.fakes_armed;
          plan.reason += ",fake(" + fake->layers + ")";
          if (copies > 1) {
            plan.reason += "x" + str::from_u64(copies);
          }
          log_debug(log::Sub::eng, log::Event::packet_trace, "fake approved",
                    {{"layers", fake->layers},
                     {"ttl", str::from_u64(fake->ttl)},
                     {"payload_len", str::from_u64(fake->payload_len)}});
        } else {
          log_warn(log::Sub::eng, log::Event::packet_trace,
                   "fake skipped, split plan continues: " + fake.error().message,
                   {{"host", flow.host}});
          record(Reason::error, &flow.key, &flow, "fake skipped: " + fake.error().message);
        }
      }
      if (fake_step != nullptr && strategy->dpi != "stateless" && plan.emissions.size() > 1) {
        plan.delay_after_first_us = fake_step->delay_us;
      }
      plan.drop_ids.push_back(flow.first_packet_id);
      for (const std::uint32_t held : flow.held_ids) {
        if (held != flow.first_packet_id) {
          plan.accept_ids.push_back(held);
        }
      }
      flow.held_ids.clear();
      flow.stage = FlowStage::done;
      flow.has_hold_deadline = false;
      flow.desync_active = true;
      flow.desync_seq = tcp->seq;
      flow.desync_len = view.payload_len;
      ++stats_.split_plans;
      log_debug(log::Sub::eng, log::Event::packet_trace, "split plan ready",
                {{"reason", plan.reason},
                 {"emissions", str::from_u64(plan.emissions.size())},
                 {"dropped", str::from_u64(plan.drop_ids.size())}});
      record(Reason::strategy_applied, &flow.key, &flow, plan.reason, plan.emissions.size());
      plans_.push_back(std::move(plan));
      if (current_is_first) {
        return Verdict::hold;
      }
      return Verdict::accept;
    }
    ++stats_.plan_failures;
    if (flow.host.empty() == false) {
      fallback_.report_failure(flow.host, now_ms);
    }
    record(Reason::plan_not_built, &flow.key, &flow, plan.reason);
  }

  // No plan: release everything and let the connection continue untouched.
  release_flow(flow);
  flow.stage = FlowStage::done;
  flow.has_hold_deadline = false;
  return Verdict::accept;
}

void Pipeline::decide(FlowState& flow, const MatchInput& input) {
  if (!profile_.has_value()) {
    flow.stage = FlowStage::done;
    record(Reason::no_strategy, &flow.key, &flow, "profile is not compiled");
    return;
  }

  const std::vector<std::size_t> candidates = profile_->candidates(input);
  if (candidates.empty()) {
    flow.stage = FlowStage::done;
    record(Reason::no_strategy, &flow.key, &flow, "no strategy matches l7/port/host; candidates=0");
    return;
  }

  const std::uint64_t now_ms = time::monotonic_ms();
  const std::size_t chosen = fallback_.choose(flow.host, candidates, now_ms);
  if (chosen != candidates.front()) {
    ++stats_.fallback_switches;
  }
  flow.strategy_index = chosen;
  flow.stage = FlowStage::decided;
  ++stats_.strategies_matched;

  const std::string host_text = flow.host.empty() ? std::string("<none>") : flow.host;
  log_debug(log::Sub::eng, log::Event::packet_trace, "strategy selected",
            {{"host", host_text},
             {"strategy", profile_->by_index(chosen) != nullptr ? profile_->by_index(chosen)->name
                                                                : std::string("?")},
             {"candidates", str::from_u64(candidates.size())},
             {"ech", flow.ech ? "1" : "0"}});
}

void Pipeline::release_flow(FlowState& flow) {
  for (const std::uint32_t id : flow.held_ids) {
    releases_.push_back(id);
    ++stats_.released;
  }
  flow.held_ids.clear();
  flow.has_hold_deadline = false;
  if (flow.stage == FlowStage::collecting) {
    flow.stage = FlowStage::done;
  }
}

void Pipeline::abort_flow(FlowState& flow) {
  release_flow(flow);
  flow.stage = FlowStage::done;
  flow.has_hold_deadline = false;
}

void Pipeline::expire(std::uint64_t now_ms) {
  if (now_ms > last_expire_ms_ && (now_ms - last_expire_ms_) < k_expire_interval_ms) {
    return;
  }
  last_expire_ms_ = now_ms;

  for (FlowState* flow : flows_.collecting()) {
    if (!flow->has_hold_deadline || now_ms < flow->hold_deadline_ms) {
      continue;
    }
    ++stats_.hold_timeouts;
    record(Reason::hold_timeout, &flow->key, flow,
           "held " + str::from_u64(flow->held_ids.size()) + " packet(s)");
    abort_flow(*flow);
  }
  shield_.expire(now_ms);
  fallback_.expire(now_ms);
  flows_.evict_expired(now_ms, options_.flow_ttl_ms);
}

std::vector<PendingPlan> Pipeline::take_plans() {
  std::vector<PendingPlan> result = std::move(plans_);
  plans_.clear();
  return result;
}

std::vector<std::uint32_t> Pipeline::take_releases() {
  std::vector<std::uint32_t> result = std::move(releases_);
  releases_.clear();
  return result;
}

std::vector<pkt::FlowKey> Pipeline::take_tlsrec_flows() {
  std::vector<pkt::FlowKey> result = std::move(tlsrec_flows_);
  tlsrec_flows_.clear();
  return result;
}

std::optional<std::vector<std::uint8_t>> Pipeline::take_replacement(std::uint32_t id) {
  const auto position = replacements_.find(id);
  if (position == replacements_.end()) {
    return std::nullopt;
  }
  std::vector<std::uint8_t> bytes = std::move(position->second);
  replacements_.erase(position);
  return bytes;
}

void Pipeline::release_all() {
  for (FlowState* flow : flows_.all()) {
    release_flow(*flow);
  }
}

}  // namespace kestrel::engine
