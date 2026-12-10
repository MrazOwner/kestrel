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
#include "engine/engine_pipeline.h"
#include "engine/engine_plan.h"
#include "log/log.h"
#include "nfqueue/nfq.h"
#include "nfqueue/nfq_queue_stats.h"
#include "nfqueue/nft.h"
#include "nfqueue/nft_rules.h"
#include "nfqueue/raw_emit.h"
#include "util/result.h"
#include "util/str.h"
#include "util/time.h"

namespace kestrel::app {

namespace {

constexpr std::uint32_t k_queue_maxlen = 8192;
// Short enough to service HOLD deadlines (default 100 ms).
constexpr int k_poll_timeout_ms = 50;
constexpr int k_drain_rounds = 32;

bool pollin(const pollfd& descriptor) {
  const auto events = static_cast<unsigned short>(descriptor.revents);
  return (events & static_cast<unsigned short>(POLLIN)) != 0;
}

void log_queue_stats(const nfq::Nfq& queue, const engine::Pipeline& pipeline,
                     std::uint64_t emissions_sent) {
  const nfq::NfqStats& stats = queue.stats();
  const engine::PipelineStats& pipelined = pipeline.stats();
  log_info(log::Sub::nfq, log::Event::daemon_stats, "queue statistics",
           {{"packets_out", str::from_u64(stats.egress_seen)},
            {"packets_in", str::from_u64(stats.ingress_seen)},
            {"accepted", str::from_u64(stats.accepted)},
            {"dropped", str::from_u64(stats.dropped)},
            {"held_now", str::from_u64(queue.held_count())},
            {"held_total", str::from_u64(stats.held)},
            {"packets_parsed", str::from_u64(stats.parsed)},
            {"malformed", str::from_u64(stats.malformed)},
            {"truncated", str::from_u64(stats.truncated)}});
  log_info(log::Sub::eng, log::Event::daemon_stats, "pipeline statistics",
           {{"flow_count", str::from_u64(pipeline.flow_count())},
            {"hello_ok", str::from_u64(pipelined.hello_ok)},
            {"hello_malformed", str::from_u64(pipelined.hello_malformed)},
            {"hold_timeouts", str::from_u64(pipelined.hold_timeouts)},
            {"gap_aborts", str::from_u64(pipelined.gap_aborts)},
            {"released", str::from_u64(pipelined.released)},
            {"strategies_matched", str::from_u64(pipelined.strategies_matched)},
            {"split_plans", str::from_u64(pipelined.split_plans)},
            {"plan_failures", str::from_u64(pipelined.plan_failures)},
            {"fakes_armed", str::from_u64(pipelined.fakes_armed)},
            {"fake_leaks", str::from_u64(pipelined.fake_leaks)},
            {"shield_drops", str::from_u64(pipelined.shield_drops)},
            {"emissions_sent", str::from_u64(emissions_sent)}});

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

nfq::Verdict decide(void* user, const pkt::PktView& view, std::uint32_t id, bool egress) {
  auto& pipeline = *static_cast<engine::Pipeline*>(user);
  switch (pipeline.on_packet(view, id, egress)) {
    case engine::Verdict::accept:
      return nfq::Verdict::accept;
    case engine::Verdict::drop:
      return nfq::Verdict::drop;
    case engine::Verdict::hold:
      return nfq::Verdict::hold;
  }
  return nfq::Verdict::accept;
}

std::uint64_t execute_plans(std::vector<engine::PendingPlan> plans, nfq::Nfq& queue,
                            nfq::RawEmitter* emitter) {
  std::uint64_t emissions_sent = 0;
  for (engine::PendingPlan& plan : plans) {
    bool emitted = emitter != nullptr;
    if (emitter != nullptr) {
      for (const engine::Emission& emission : plan.emissions) {
        if (emission.bytes.empty()) {
          continue;
        }
        const auto family = (emission.bytes[0] >> 4u) == 6 ? nfq::IpFamily::v6 : nfq::IpFamily::v4;
        const auto sent = emitter->send(family, emission.bytes);
        if (!sent) {
          log_warn(log::Sub::nfq, log::Event::nfq_error,
                   "cannot emit a replacement packet: " + sent.error().message,
                   {{"reason", plan.reason}});
          emitted = false;
          break;
        }
        ++emissions_sent;
      }
    }
    if (!emitted) {
      // Transactional fallback: pass the original packets through instead of
      // tearing the connection with a half-emitted stream.
      for (const std::uint32_t id : plan.drop_ids) {
        const auto accepted = queue.accept(id);
        if (!accepted) {
          log_debug(log::Sub::nfq, log::Event::nfq_error, accepted.error().message);
        }
      }
      for (const std::uint32_t id : plan.accept_ids) {
        const auto accepted = queue.accept(id);
        if (!accepted) {
          log_debug(log::Sub::nfq, log::Event::nfq_error, accepted.error().message);
        }
      }
      log_warn(log::Sub::eng, log::Event::packet_trace,
               "split plan abandoned, traffic passed through", {{"reason", plan.reason}});
      continue;
    }
    for (const std::uint32_t id : plan.drop_ids) {
      const auto dropped = queue.drop(id);
      if (!dropped) {
        log_debug(log::Sub::nfq, log::Event::nfq_error, dropped.error().message);
      }
    }
    for (const std::uint32_t id : plan.accept_ids) {
      const auto accepted = queue.accept(id);
      if (!accepted) {
        log_debug(log::Sub::nfq, log::Event::nfq_error, accepted.error().message);
      }
    }
    log_debug(log::Sub::eng, log::Event::packet_trace, "split plan executed",
              {{"reason", plan.reason},
               {"emissions", str::from_u64(plan.emissions.size())},
               {"dropped", str::from_u64(plan.drop_ids.size())}});
  }
  return emissions_sent;
}

void release_held(nfq::Nfq& queue, engine::Pipeline& pipeline) {
  pipeline.release_all();
  for (const std::uint32_t id : pipeline.take_releases()) {
    const auto accepted = queue.accept(id);
    if (!accepted) {
      log_debug(log::Sub::nfq, log::Event::nfq_error, accepted.error().message);
    }
  }
}

void accept_releases(nfq::Nfq& queue, const std::vector<std::uint32_t>& releases) {
  for (const std::uint32_t id : releases) {
    const auto accepted = queue.accept(id);
    if (!accepted) {
      log_debug(log::Sub::nfq, log::Event::nfq_error, accepted.error().message);
    }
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

  auto emitter = nfq::RawEmitter::open(nfq::k_fake_mark);
  if (!emitter) {
    log_warn(log::Sub::nfq, log::Event::nfq_error,
             "raw emitter unavailable, desync is disabled: " + emitter.error().message);
  }
  engine::PipelineOptions pipeline_options;
  pipeline_options.desync_enabled = emitter.has_value();
  engine::Pipeline pipeline(config, pipeline_options);
  auto queue = nfq::Nfq::open(config, k_queue_maxlen, &decide, &pipeline);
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

  std::uint64_t emissions_sent = 0;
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
              log_queue_stats(**queue, pipeline, emissions_sent);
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
    emissions_sent +=
        execute_plans(pipeline.take_plans(), **queue, emitter.has_value() ? &*emitter : nullptr);
    accept_releases(**queue, pipeline.take_releases());
    pipeline.expire(time::monotonic_ms());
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

  emissions_sent +=
      execute_plans(pipeline.take_plans(), **queue, emitter.has_value() ? &*emitter : nullptr);
  release_held(**queue, pipeline);
  drain_queue(**queue);
  log_queue_stats(**queue, pipeline, emissions_sent);
  log_info(log::Sub::app, log::Event::app_shutdown, "stopped");
  return result;
}

}  // namespace kestrel::app
