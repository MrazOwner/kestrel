#include "log/log_event.h"

#include <array>
#include <string_view>

namespace kestrel::log {

namespace {

constexpr std::array<std::string_view, k_sub_count> k_sub_names = {
    "app", "cfg", "cli", "log", "pkt", "eng", "nfq", "cap", "nft"};

constexpr std::array<std::string_view, k_event_count> k_event_names = {
    "app.start",           "app.ready",          "app.shutdown",
    "cfg.loaded",          "cfg.compile_failed", "cli.usage",
    "cli.unknown_command", "cli.no_command",     "cli.bad_option",
    "dry_run.ok",          "not_implemented",    "nft.installed",
    "nft.install_failed",  "nft.removed",        "nfq.ready",
    "nfq.error",           "daemon.ready",       "daemon.stopping",
    "daemon.stats",        "signal.received",    "reload.ignored",
    "caps.missing",        "doctor.report",      "selftest.done",
    "pkt.trace",           "conntrack.flushed",  "conntrack.flush_failed",
};

}  // namespace

std::string_view to_string(Sub sub) {
  return k_sub_names[static_cast<std::uint8_t>(sub)];
}

std::string_view event_name(Event event) {
  return k_event_names[static_cast<std::uint8_t>(event)];
}

}  // namespace kestrel::log
