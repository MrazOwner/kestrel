#include "engine/engine_match.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

#include <optional>
#include <string>
#include "util/str.h"

namespace kestrel::engine {

bool host_matches(std::string_view pattern, std::string_view host) {
  if (pattern.empty()) {
    return true;
  }
  if (host.empty()) {
    return false;
  }
  if (str::iequals(pattern, host)) {
    return true;
  }
  if (pattern.size() + 1 >= host.size()) {
    return false;
  }
  const std::string_view suffix = host.substr(host.size() - pattern.size());
  return host[host.size() - pattern.size() - 1] == '.' && str::iequals(suffix, pattern);
}

std::optional<std::size_t> match_strategy(const cfg::Config& config, const MatchInput& input) {
  for (std::size_t index = 0; index < config.strategies.size(); ++index) {
    const cfg::Strategy& strategy = config.strategies[index];

    if (strategy.dports.empty()) {
      // no port filter: matches any port
    } else if (std::find(strategy.dports.begin(), strategy.dports.end(), input.dport) ==
               strategy.dports.end()) {
      continue;
    }

    if (strategy.l7 != cfg::L7::any) {
      const bool matches = [&]() {
        switch (strategy.l7) {
          case cfg::L7::tls:
            return input.proto == l7::Proto::tls;
          case cfg::L7::http:
            return input.proto == l7::Proto::http;
          case cfg::L7::quic:
            return input.proto == l7::Proto::quic || input.proto == l7::Proto::udp;
          case cfg::L7::udp:
            return input.proto == l7::Proto::udp || input.proto == l7::Proto::quic ||
                   input.proto == l7::Proto::stun || input.proto == l7::Proto::rtp;
          case cfg::L7::stun:
            return input.proto == l7::Proto::stun;
          case cfg::L7::rtp:
            return input.proto == l7::Proto::rtp;
          case cfg::L7::any:
            return true;
        }
        return false;
      }();
      if (!matches) {
        continue;
      }
    }

    if (!strategy.hosts.empty()) {
      bool host_ok = false;
      for (const std::string& pattern : strategy.hosts) {
        if (host_matches(pattern, input.host)) {
          host_ok = true;
          break;
        }
      }
      if (!host_ok) {
        continue;
      }
    }

    return index;
  }
  return std::nullopt;
}

}  // namespace kestrel::engine
