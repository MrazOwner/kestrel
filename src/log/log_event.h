#pragma once

#include <cstdint>
#include <string_view>

namespace kestrel::log {

// Log tags. Append-only: the numeric value must never be reshuffled.
enum class Sub : std::uint8_t { app, cfg, cli, log, pkt, eng, nfq, cap, nft };

inline constexpr std::uint8_t k_sub_count = 9;

// Stable event identifiers. Names are used in logs, capture annotations and
// `kestrel explain`; treat them as an external contract (docs/log-events.md).
enum class Event : std::uint8_t {
  app_start,
  app_ready,
  app_shutdown,
  cfg_loaded,
  cfg_compile_failed,
  cli_usage,
  cli_unknown_command,
  cli_no_command,
  cli_bad_option,
  dry_run_ok,
  not_implemented,
  nft_installed,
  nft_install_failed,
  nft_removed,
  nfq_ready,
  nfq_error,
  daemon_ready,
  daemon_stopping,
  daemon_stats,
  signal_received,
  reload_ignored,
  caps_missing,
  doctor_report,
  selftest_done,
  packet_trace,
  conntrack_flushed,
  conntrack_flush_failed,
};

inline constexpr std::uint8_t k_event_count = 27;

[[nodiscard]] std::string_view to_string(Sub sub);
[[nodiscard]] std::string_view event_name(Event event);

}  // namespace kestrel::log
