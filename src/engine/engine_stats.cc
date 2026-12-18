#include "engine/engine_stats.h"

#include <string>

#include <string_view>
#include "util/str.h"

namespace kestrel::engine {

std::string format_text(const Stats& stats) {
  std::string out;
  const auto add = [&out](std::string_view key, std::uint64_t value) {
    if (!out.empty()) {
      out.push_back(' ');
    }
    out.append(key);
    out.push_back('=');
    out.append(str::from_u64(value));
  };
  add("packets", stats.packets);
  add("held", stats.held);
  add("released", stats.released);
  add("hello_ok", stats.hello_ok);
  add("hello_malformed", stats.hello_malformed);
  add("hold_timeouts", stats.hold_timeouts);
  add("gap_aborts", stats.gap_aborts);
  add("strategies_matched", stats.strategies_matched);
  add("flows_created", stats.flows_created);
  add("split_plans", stats.split_plans);
  add("plan_failures", stats.plan_failures);
  add("fakes_armed", stats.fakes_armed);
  add("fake_leaks", stats.fake_leaks);
  add("shield_drops", stats.shield_drops);
  add("fallback_switches", stats.fallback_switches);
  add("filtered_rst", stats.filtered_rst);
  add("filtered_redirect", stats.filtered_redirect);
  add("blocked", stats.blocked);
  add("voice_stalls", stats.voice_stalls);
  add("voice_rearms", stats.voice_rearms);
  add("tlsrec_flows", stats.tlsrec_flows);
  add("tlsrec_seq_rewrites", stats.tlsrec_seq_rewrites);
  add("tlsrec_ack_rewrites", stats.tlsrec_ack_rewrites);
  add("morph_pulses", stats.morph_pulses);
  add("auto_ttl_probes", stats.auto_ttl_probes);
  add("auto_ttl_replies", stats.auto_ttl_replies);
  add("auto_ttl_learned", stats.auto_ttl_learned);
  add("auto_ttl_fallbacks", stats.auto_ttl_fallbacks);
  add("explanations", stats.explanations);
  return out;
}

}  // namespace kestrel::engine
