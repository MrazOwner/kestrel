#include "engine/engine_strategy.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <utility>
#include "util/str.h"

namespace kestrel::engine {

namespace {

bool port_matches(const CompiledStrategy& strategy, std::uint16_t dport) {
  if (strategy.dports.empty() && strategy.dport_ranges.empty()) {
    return true;
  }
  if (std::find(strategy.dports.begin(), strategy.dports.end(), dport) != strategy.dports.end()) {
    return true;
  }
  for (const cfg::DportRange& range : strategy.dport_ranges) {
    if (dport >= range.first && dport <= range.last) {
      return true;
    }
  }
  return false;
}

bool l7_matches(const CompiledStrategy& strategy, l7::Proto proto) {
  switch (strategy.l7) {
    case cfg::L7::any:
      return true;
    case cfg::L7::tls:
      return proto == l7::Proto::tls;
    case cfg::L7::http:
      return proto == l7::Proto::http;
    case cfg::L7::quic:
      // QUIC detection is port-based (UDP at the configured dports).
      return proto == l7::Proto::quic || proto == l7::Proto::udp;
    case cfg::L7::udp:
      // Plain UDP strategies also cover STUN/RTP voice traffic.
      return proto == l7::Proto::udp || proto == l7::Proto::quic || proto == l7::Proto::stun ||
             proto == l7::Proto::rtp;
    case cfg::L7::stun:
      return proto == l7::Proto::stun;
    case cfg::L7::rtp:
      return proto == l7::Proto::rtp;
  }
  return false;
}

bool strategy_host_matches(const CompiledStrategy& strategy, const MatchInput& input) {
  if (strategy.fallback) {
    return true;
  }
  if (!input.host.empty()) {
    // Domain lists take precedence whenever the SNI is known.
    return cfg::domain_matches(strategy.domains, input.host) ||
           cfg::glob_matches(strategy.globs, input.host);
  }
  // ECH / no SNI: only IP/CIDR lists can decide, domain strategies cannot.
  return !strategy.nets.empty() && cfg::net_matches(strategy.nets, input.dst, input.dst_ipv6);
}

}  // namespace

Result<Profile> Profile::compile(const cfg::CompiledConfig& source) {
  Profile profile;
  profile.strategies_.reserve(source.cfg.strategies.size());
  for (std::size_t index = 0; index < source.cfg.strategies.size(); ++index) {
    const cfg::Strategy& strategy = source.cfg.strategies[index];
    CompiledStrategy compiled;
    compiled.index = index;
    compiled.name = strategy.name;
    compiled.l7 = strategy.l7;
    compiled.dports = strategy.dports;
    compiled.dport_ranges = strategy.dport_ranges;
    compiled.steps = strategy.steps;
    compiled.dpi = strategy.dpi;
    if (index < source.strategies.size()) {
      compiled.domains = source.strategies[index].domains;
      compiled.globs = source.strategies[index].globs;
      compiled.nets = source.strategies[index].nets;
      compiled.fallback = source.strategies[index].fallback;
    } else {
      compiled.fallback = strategy.hosts.empty() && strategy.lists.empty();
    }
    profile.strategies_.push_back(std::move(compiled));
  }
  if (profile.strategies_.empty()) {
    return fail(Err::config, "profile: at least one strategy is required");
  }
  return profile;
}

std::vector<std::size_t> Profile::candidates(const MatchInput& input) const {
  std::vector<std::size_t> result;
  for (const CompiledStrategy& strategy : strategies_) {
    if (!port_matches(strategy, input.dport) || !l7_matches(strategy, input.proto) ||
        !strategy_host_matches(strategy, input)) {
      continue;
    }
    if (strategy.dpi == "ech" && !input.ech) {
      continue;  // explicitly an ECH-only strategy
    }
    result.push_back(strategy.index);
  }
  return result;
}

const CompiledStrategy* Profile::match(const MatchInput& input) const {
  const auto matched = candidates(input);
  return matched.empty() ? nullptr : by_index(matched.front());
}

const CompiledStrategy* Profile::by_index(std::size_t index) const {
  for (const CompiledStrategy& strategy : strategies_) {
    if (strategy.index == index) {
      return &strategy;
    }
  }
  return nullptr;
}

}  // namespace kestrel::engine
