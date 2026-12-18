#pragma once

#include <cstdint>
#include <string_view>

namespace kestrel::engine {

// Stable reason codes for decisions. They are logged, recorded in explanations
// and printed by `kestrel explain`; treat the string form as an external
// contract (docs/reasoning.md will be generated from this list).
enum class Reason : std::uint8_t {
  none = 0,
  ingress,
  no_payload,
  not_handled_protocol,
  no_strategy,
  hello_incomplete,
  hello_malformed,
  gap,
  hold_timeout,
  plan_not_built,
  strategy_applied,
  retransmit_resplit,
  shield_drop,
  fake_leak,
  fallback_switch,
  limit_reached,
  error,
  injected_rst,
  injected_redirect,
  blocked,
  voice_rearm,
  auto_ttl,
};

[[nodiscard]] std::string_view to_string(Reason reason);

// Short actionable hint for `kestrel explain` / logs.
[[nodiscard]] std::string_view hint(Reason reason);

}  // namespace kestrel::engine
