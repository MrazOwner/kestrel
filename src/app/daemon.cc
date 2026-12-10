#include "app/daemon.h"

#include <poll.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <string>

#include "app/caps.h"
#include "app/sdnotify.h"
#include "app/signals.h"
#include "log/log.h"
#include "nfqueue/nfq.h"
#include "nfqueue/nft.h"
#include "nfqueue/nft_rules.h"
#include "nfqueue/queue_stats.h"
#include "util/result.h"
#include "util/str.h"

namespace kestrel::app {

namespace {

constexpr std::uint32_t k_queue_maxlen = 8192;
constexpr int k_poll_timeout_ms = 1000;
constexpr int k_drain_rounds = 32;

bool pollin(const pollfd& descriptor) {
  const auto events = static_cast<unsigned short>(descriptor.revents);
  return (events & static_cast<unsigned short>(POLLIN)) != 0;
}

void log_queue_stats(const nfq::Nfq& queue) {
  const nfq::NfqStats& stats = queue.stats();
  log_info(log::Sub::nfq, log::Event::daemon_stats, "queue statistics",
           {{"packets_out", str::from_u64(stats.egress_seen)},
            {"packets_in", str::from_u64(stats.ingress_seen)},
            {"accepted", str::from_u64(stats.accepted)},
            {"packets_parsed", str::from_u64(stats.parsed)},
            {"malformed", str::from_u64(stats.malformed)},
            {"truncated", str::from_u64(stats.truncated)}});

  const auto kernel_stats = nfq::read_queue_stats();
  if (!kernel_stats) {
    log_debug(log::Sub::nfq, log::Event::daemon_stats, kernel_stats.error().message);
    return;
  }
  for (const nfq::QueueStats& entry : *kernel_stats) {
    log_info(log::Sub::nfq, log::Event::daemon_stats, "kernel queue counters",
             {{"queue", str::from_u64(entry.queue_num)},
              {"total", str::from_u64(entry.queue_total)},
              {"queue_dropped", str::from_u64(entry.queue_dropped)},
              {"user_dropped", str::from_u64(entry.user_dropped)},
              {"maxlen", str::from_u64(entry.maxlen)}});
  }
}

void drain_queue(nfq::Nfq& queue) {
  for (int round = 0; round < k_drain_rounds; ++round) {
    const nfq::NfqStats before = queue.stats();
    const auto handled = queue.handle_readable();
    if (!handled) {
      return;
    }
    const nfq::NfqStats& after = queue.stats();
    if (after.egress_seen == before.egress_seen && after.ingress_seen == before.ingress_seen) {
      return;
    }
  }
}

}  // namespace

int run_daemon(const cfg::Config& config) {
  if (!has_required_capabilities()) {
    log_err(log::Sub::cap, log::Event::caps_missing, "CAP_NET_ADMIN and CAP_NET_RAW are required",
            {{"hint", "run as root or grant the capabilities (systemd AmbientCapabilities)"}});
    return exit_code(Err::caps);
  }

  // Signals are blocked and handled through signalfd before any state exists,
  // so SIGTERM during startup cannot leave half-installed rules behind.
  Signals signals;
  if (signals.fd() < 0) {
    log_err(log::Sub::app, log::Event::daemon_ready, "cannot create signalfd");
    return exit_code(Err::runtime);
  }

  auto queue = nfq::Nfq::open(config, k_queue_maxlen);
  if (!queue) {
    log_err(log::Sub::nfq, log::Event::nfq_error, queue.error().message);
    return exit_code(queue.error().code);
  }

  const auto applied = nfq::nft_run(nfq::render_ruleset(config));
  if (!applied) {
    log_err(log::Sub::nft, log::Event::nft_install_failed, applied.error().message);
    return exit_code(applied.error().code);
  }
  log_info(log::Sub::nft, log::Event::nft_installed, "nftables table installed",
           {{"table", config.table},
            {"queue_out", str::from_u64(config.queues.out)},
            {"queue_in", str::from_u64(config.queues.in)}});

  notify_status("ready");
  notify_ready();
  log_info(log::Sub::app, log::Event::daemon_ready, "kestrel is ready");

  int result = 0;
  bool running = true;
  while (running) {
    pollfd descriptors[2] = {};
    descriptors[0].fd = (*queue)->fd();
    descriptors[0].events = POLLIN;
    descriptors[1].fd = signals.fd();
    descriptors[1].events = POLLIN;

    const int ready = ::poll(descriptors, 2, k_poll_timeout_ms);
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      log_err(log::Sub::app, log::Event::daemon_ready,
              std::string("poll failed: ") + std::strerror(errno));
      result = exit_code(Err::runtime);
      break;
    }
    if (ready > 0) {
      if (pollin(descriptors[0])) {
        const auto handled = (*queue)->handle_readable();
        if (!handled) {
          log_err(log::Sub::nfq, log::Event::nfq_error, handled.error().message);
          result = exit_code(handled.error().code);
          break;
        }
      }
      if (pollin(descriptors[1])) {
        int signal = 0;
        while ((signal = signals.next()) >= 0) {
          switch (signal) {
            case SIGTERM:
            case SIGINT:
              log_info(log::Sub::app, log::Event::signal_received, "shutdown requested",
                       {{"signal", signal == SIGTERM ? "SIGTERM" : "SIGINT"}});
              running = false;
              break;
            case SIGHUP:
              log_warn(log::Sub::cfg, log::Event::reload_ignored,
                       "config reload arrives in a later phase; keeping the current config");
              break;
            case SIGUSR1:
              log_queue_stats(**queue);
              break;
            case SIGUSR2:
              log_info(log::Sub::app, log::Event::signal_received, "SIGUSR2 received",
                       {{"action", "ignored in phase 1"}});
              break;
            default:
              break;
          }
        }
      }
    }
    notify_watchdog();
  }

  notify_stopping();
  log_info(log::Sub::app, log::Event::daemon_stopping, "stopping");

  // Remove the rules first: no new packets may enter the queue after this.
  const auto removed = nfq::nft_run(nfq::render_destroy(config.table));
  if (!removed) {
    log_warn(log::Sub::nft, log::Event::nft_removed,
             "failed to remove the nftables table: " + removed.error().message,
             {{"hint", "'kestrel run' removes stale rules on the next start"}});
  } else {
    log_info(log::Sub::nft, log::Event::nft_removed, "nftables table removed");
  }

  drain_queue(**queue);
  log_queue_stats(**queue);
  log_info(log::Sub::app, log::Event::app_shutdown, "stopped");
  return result;
}

}  // namespace kestrel::app
