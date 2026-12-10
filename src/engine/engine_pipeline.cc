#include "engine/engine_pipeline.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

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

}  // namespace

Pipeline::Pipeline(const cfg::Config& config, PipelineOptions options)
    : config_(config), options_(options) {}

Verdict Pipeline::on_packet(const pkt::PktView& view, std::uint32_t id, bool egress) {
  ++stats_.packets;
  if (!egress) {
    return Verdict::accept;  // phase 3 handles outgoing traffic only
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
  decide(flow, tcp->dst_port);
  release_flow(flow);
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
  flows_.evict_expired(now_ms, options_.flow_ttl_ms);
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
