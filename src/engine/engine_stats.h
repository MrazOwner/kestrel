#pragma once

#include <cstdint>
#include <string>

namespace kestrel::engine {

// Counters for the whole decision path. Kept in one plain struct so the daemon,
// explanations and future control socket all read the same numbers.
struct Stats {
  std::uint64_t packets{0};
  std::uint64_t held{0};
  std::uint64_t released{0};
  std::uint64_t hello_ok{0};
  std::uint64_t hello_malformed{0};
  std::uint64_t hold_timeouts{0};
  std::uint64_t gap_aborts{0};
  std::uint64_t strategies_matched{0};
  std::uint64_t flows_created{0};
  std::uint64_t split_plans{0};
  std::uint64_t plan_failures{0};
  std::uint64_t fakes_armed{0};
  std::uint64_t fake_leaks{0};
  std::uint64_t shield_drops{0};
  std::uint64_t fallback_switches{0};
  std::uint64_t filtered_rst{0};
  std::uint64_t filtered_redirect{0};
  std::uint64_t blocked{0};
  std::uint64_t voice_stalls{0};
  std::uint64_t voice_rearms{0};
  std::uint64_t tlsrec_flows{0};
  std::uint64_t tlsrec_seq_rewrites{0};
  std::uint64_t tlsrec_ack_rewrites{0};
  std::uint64_t morph_pulses{0};
  std::uint64_t auto_ttl_probes{0};
  std::uint64_t auto_ttl_replies{0};
  std::uint64_t auto_ttl_learned{0};
  std::uint64_t auto_ttl_fallbacks{0};
  std::uint64_t explanations{0};
};

// "k=v k=v" for log lines.
[[nodiscard]] std::string format_text(const Stats& stats);

}  // namespace kestrel::engine
