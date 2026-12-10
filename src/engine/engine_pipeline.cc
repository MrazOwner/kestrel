#include "engine/engine_pipeline.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "desync/fake_guard.h"
#include "engine/engine_steps.h"
#include "l7/l7.h"
#include "l7/l7_tls.h"
#include "log/log.h"
#include "packets/pkt_flow.h"
#include "packets/pkt_tcp.h"
#include "util/str.h"
#include "util/time.h"

namespace kestrel::engine {

namespace {

constexpr std::uint64_t k_expire_interval_ms = 10;
// Do not keep huge GSO aggregates around: for those the split plan is skipped
// (rare: the first data packet is normally a single MSS-sized segment).
constexpr std::size_t k_max_plan_packet = std::size_t{16} * 1024;

}  // namespace

Pipeline::Pipeline(const cfg::Config& config, PipelineOptions options)
    : config_(config), options_(options) {}

Verdict Pipeline::on_packet(const pkt::PktView& view, std::uint32_t id, bool egress) {
  ++stats_.packets;
  if (!egress) {
    const std::uint64_t inbound_now = time::monotonic_ms();
    if (shield_.should_drop(view, inbound_now)) {
      ++stats_.shield_drops;
      log_debug(log::Sub::eng, log::Event::packet_trace,
                "shield: dropping inbound RST/ICMP caused by a fake");
      return Verdict::drop;
    }
    if (shield_.leak_detected(view)) {
      ++stats_.fake_leaks;
      log_warn(log::Sub::eng, log::Event::packet_trace,
               "fake reached the server: inbound ACK covers the fake sequence",
               {{"hint", "lower fake_ttl or add md5sig to the fake layers"}});
    }
    return Verdict::accept;
  }
  if (view.l4 != pkt::L4Proto::tcp || view.payload_len == 0) {
    return Verdict::accept;
  }

  const auto tcp = pkt::tcp_parse(view.l4_bytes(), view.l3_len - view.l4_offset);
  if (!tcp) {
    return Verdict::accept;
  }
  const auto key = pkt::flow_key(view);
  if (!key) {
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
    if (!overlaps) {
      return Verdict::accept;
    }
    PendingPlan plan;
    const cfg::Strategy& strategy = config_.strategies[*flow.strategy_index];
    if (build_split_plan(strategy, view, flow.sni_offset, plan)) {
      plan.drop_ids.push_back(id);
      plan.reason = "retransmit " + plan.reason;
      ++stats_.split_plans;
      log_debug(log::Sub::eng, log::Event::packet_trace, "split plan ready",
                {{"flow", pkt::flow_text(*key)},
                 {"reason", plan.reason},
                 {"emissions", str::from_u64(plan.emissions.size())}});
      plans_.push_back(std::move(plan));
      return Verdict::hold;
    }
    return Verdict::accept;
  }

  if (flow.stage == FlowStage::fresh) {
    const auto payload = view.payload();
    const l7::Proto proto = l7::classify(payload);
    if (proto == l7::Proto::http) {
      flow.stage = FlowStage::collecting;
      if (const auto host = l7::parse_http_host(payload); host.has_value()) {
        flow.host = *host;
        flow.tls = false;
        decide(flow, tcp->dst_port);
      } else {
        flow.stage = FlowStage::done;
      }
      return Verdict::accept;
    }
    if (proto != l7::Proto::tls) {
      flow.stage = FlowStage::done;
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
    abort_flow(flow);
    return Verdict::accept;
  }

  const l7::ClientHello hello = l7::parse_client_hello(flow.reasm.bytes());
  if (hello.status == l7::HelloStatus::need_more) {
    if (flow.reasm.size() >= l7::Reasm::k_max_bytes) {
      abort_flow(flow);
      return Verdict::accept;
    }
    flow.held_ids.push_back(id);
    ++stats_.held;
    log_debug(log::Sub::eng, log::Event::packet_trace, "holding packet for ClientHello",
              {{"flow", pkt::flow_text(*key)},
               {"got", str::from_u64(flow.reasm.size())},
               {"need", str::from_u64(hello.needed)},
               {"payload", str::from_u64(view.payload_len)}});
    return Verdict::hold;
  }

  if (hello.status == l7::HelloStatus::malformed) {
    ++stats_.hello_malformed;
    log_debug(log::Sub::eng, log::Event::packet_trace, "client hello is malformed",
              {{"flow", pkt::flow_text(*key)}});
    abort_flow(flow);
    return Verdict::accept;
  }

  ++stats_.hello_ok;
  flow.host = hello.sni;
  flow.ech = hello.ech;
  flow.sni_offset = hello.sni.empty() ? std::nullopt : std::optional<std::size_t>(hello.sni_offset);
  decide(flow, tcp->dst_port);

  const bool current_is_first = flow.has_first_packet && flow.first_packet_id == id;
  if (flow.strategy_index.has_value() && flow.has_first_packet) {
    const auto first_view = pkt::parse(
        std::span<const std::uint8_t>(flow.first_packet.data(), flow.first_packet.size()));
    PendingPlan plan;
    if (first_view) {
      const cfg::Strategy& strategy = config_.strategies[*flow.strategy_index];
      if (build_split_plan(strategy, *first_view, flow.sni_offset, plan)) {
        const cfg::Step* fake_step = nullptr;
        for (const cfg::Step& step : strategy.steps) {
          if (step.kind == cfg::StepKind::fake) {
            fake_step = &step;
            break;
          }
        }
        if (fake_step != nullptr) {
          desync::FakeParams fake_params;
          fake_params.ttl = fake_step->fake_ttl;
          for (const cfg::Fooling fooling : fake_step->fool) {
            fake_params.badsum = fake_params.badsum || fooling == cfg::Fooling::badsum;
            fake_params.badseq = fake_params.badseq || fooling == cfg::Fooling::badseq;
            fake_params.md5sig = fake_params.md5sig || fooling == cfg::Fooling::md5sig;
          }
          const auto fake =
              desync::make_fake(*first_view, fake_params, flow.host, config_.fake_ttl);
          if (fake.has_value()) {
            plan.emissions.insert(plan.emissions.begin(), Emission{fake->bytes});
            shield_.arm(*key, fake->seq, fake->payload_len, now_ms);
            ++stats_.fakes_armed;
            plan.reason += ",fake(" + fake->layers + ")";
            log_debug(log::Sub::eng, log::Event::packet_trace, "fake approved",
                      {{"layers", fake->layers},
                       {"ttl", str::from_u64(fake->ttl)},
                       {"payload_len", str::from_u64(fake->payload_len)}});
          } else {
            log_debug(log::Sub::eng, log::Event::packet_trace,
                      "fake not built: " + fake.error().message);
          }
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
                  {{"flow", pkt::flow_text(*key)},
                   {"reason", plan.reason},
                   {"emissions", str::from_u64(plan.emissions.size())},
                   {"dropped", str::from_u64(plan.drop_ids.size())},
                   {"accepted", str::from_u64(plan.accept_ids.size())}});
        plans_.push_back(std::move(plan));
        // The first packet must be held so the executor can drop it after the
        // replacement segments are on the wire.
        if (current_is_first) {
          return Verdict::hold;
        }
        return Verdict::accept;
      }
    }
    ++stats_.plan_failures;
    log_debug(log::Sub::eng, log::Event::packet_trace, "split plan not built",
              {{"flow", pkt::flow_text(*key)}, {"reason", plan.reason}});
  }

  // No plan: release everything and let the connection continue untouched.
  release_flow(flow);
  flow.stage = FlowStage::done;
  flow.has_hold_deadline = false;
  return Verdict::accept;
}

void Pipeline::decide(FlowState& flow, std::uint16_t dport) {
  MatchInput input;
  input.dport = dport;
  input.proto = flow.tls ? l7::Proto::tls : l7::Proto::http;
  input.host = flow.host;
  input.ech = flow.ech;

  const auto strategy = match_strategy(config_, input);
  const std::string host_text = flow.host.empty() ? std::string("<none>") : flow.host;
  if (!strategy.has_value()) {
    flow.stage = FlowStage::done;
    log_debug(log::Sub::eng, log::Event::packet_trace, "no matching strategy",
              {{"host", host_text}, {"ech", flow.ech ? "1" : "0"}});
    return;
  }

  flow.strategy_index = strategy;
  flow.stage = FlowStage::decided;
  ++stats_.strategies_matched;
  log_debug(log::Sub::eng, log::Event::packet_trace, "strategy selected",
            {{"host", host_text},
             {"strategy", config_.strategies[*strategy].name},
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
    log_debug(log::Sub::eng, log::Event::packet_trace, "client hello hold timed out",
              {{"held", str::from_u64(flow->held_ids.size())}});
    abort_flow(*flow);
  }
  shield_.expire(now_ms);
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

void Pipeline::release_all() {
  for (FlowState* flow : flows_.all()) {
    release_flow(*flow);
  }
}

}  // namespace kestrel::engine
