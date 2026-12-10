#include "engine/engine_strategy.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "util/str.h"

namespace kestrel::engine {

namespace {

bool port_matches(const CompiledStrategy& strategy, std::uint16_t dport) {
  if (strategy.dports.empty()) {
    return true;
  }
  return std::find(strategy.dports.begin(), strategy.dports.end(), dport) != strategy.dports.end();
}

bool l7_matches(const CompiledStrategy& strategy, l7::Proto proto) {
  if (strategy.l7 == cfg::L7::any) {
    return true;
  }
  const l7::Proto expected = strategy.l7 == cfg::L7::tls ? l7::Proto::tls : l7::Proto::http;
  return proto == expected;
}

bool strategy_host_matches(const CompiledStrategy& strategy, const MatchInput& input) {
  if (strategy.fallback) {
    return true;
  }
  if (!input.host.empty()) {
    // Domain lists take precedence whenever the SNI is known.
    return cfg::domain_matches(strategy.domains, input.host);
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
    compiled.steps = strategy.steps;
    compiled.dpi = strategy.dpi;
    if (index < source.strategies.size()) {
      compiled.domains = source.strategies[index].domains;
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
