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

bool host_matches_all(const CompiledStrategy& strategy, std::string_view host) {
  if (strategy.hosts.empty()) {
    return true;
  }
  // ECH (or a ClientHello without SNI) gives an empty host: host-restricted
  // strategies cannot match, so fall back to host-less ones instead of failing.
  if (host.empty()) {
    return false;
  }
  for (const std::string& pattern : strategy.hosts) {
    if (host_matches(pattern, host)) {
      return true;
    }
  }
  return false;
}

}  // namespace

Result<Profile> Profile::compile(const cfg::Config& config) {
  Profile profile;
  profile.strategies_.reserve(config.strategies.size());
  for (std::size_t index = 0; index < config.strategies.size(); ++index) {
    const cfg::Strategy& strategy = config.strategies[index];
    CompiledStrategy compiled;
    compiled.index = index;
    compiled.name = strategy.name;
    compiled.l7 = strategy.l7;
    compiled.dports = strategy.dports;
    compiled.hosts = strategy.hosts;
    compiled.steps = strategy.steps;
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
        !host_matches_all(strategy, input.host)) {
      continue;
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
