#include "app/daemon.h"

#include <arpa/inet.h>
#include <poll.h>
#include <unistd.h>

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "app/caps.h"
#include "app/ctl.h"
#include "app/sdnotify.h"
#include "app/signals.h"
#include "capture/capture.h"
#include "engine/engine_explain.h"
#include "engine/engine_pipeline.h"
#include "engine/engine_plan.h"
#include "log/log.h"
#include "nfqueue/conntrack.h"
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
  const engine::Stats& pipelined = pipeline.stats();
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
            {"counters", engine::format_text(pipelined)},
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

struct Decider {
  engine::Pipeline* pipeline{nullptr};
  capture::Capture* capture{nullptr};
};

nfq::Decision decide(void* user, const pkt::PktView& view, std::uint32_t id, bool egress) {
  auto& decider = *static_cast<Decider*>(user);
  const std::uint64_t explanations_before = decider.pipeline->stats().explanations;
  const engine::Verdict verdict = decider.pipeline->on_packet(view, id, egress);
  if (decider.capture != nullptr) {
    std::optional<engine::Explanation> decision;
    if (decider.pipeline->stats().explanations != explanations_before) {
      decision = decider.pipeline->last_explanation();
    }
    decider.capture->on_packet(view.bytes, egress, decision, time::monotonic_ms() * 1000);
  }
  nfq::Decision decision;
  switch (verdict) {
    case engine::Verdict::accept: {
      decision.verdict = nfq::Verdict::accept;
      if (auto replaced = decider.pipeline->take_replacement(id); replaced.has_value()) {
        decision.bytes = std::move(*replaced);
      }
      break;
    }
    case engine::Verdict::drop:
      decision.verdict = nfq::Verdict::drop;
      break;
    case engine::Verdict::hold:
      decision.verdict = nfq::Verdict::hold;
      break;
  }
  return decision;
}

const std::string& blackbox_path(const capture::Capture& capture) {
  static std::string path;
  path = capture.pcap_path() + ".blackbox.jsonl";
  return path;
}

void dump_blackbox_if_enabled(const capture::Capture* capture) {
  if (capture == nullptr) {
    return;
  }
  const std::string& path = blackbox_path(*capture);
  const auto dumped = capture->dump_blackbox(path);
  if (!dumped) {
    log_warn(log::Sub::app, log::Event::daemon_stats, dumped.error().message);
    return;
  }
  log_info(log::Sub::app, log::Event::daemon_stats, "blackbox dumped",
           {{"path", path}, {"events", str::from_u64(capture->ring_size())}});
}

std::uint64_t execute_plans(std::vector<engine::PendingPlan> plans, nfq::Nfq& queue,
                            nfq::RawEmitter* emitter) {
  std::uint64_t emissions_sent = 0;
  for (engine::PendingPlan& plan : plans) {
    bool emitted = emitter != nullptr;
    if (emitter != nullptr) {
      std::size_t plan_emissions = 0;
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
        ++plan_emissions;
        if (plan_emissions == 1 && plan.delay_after_first_us > 0) {
          ::usleep(plan.delay_after_first_us);
        }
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

void register_tlsrec_flows(engine::Pipeline& pipeline, const cfg::Config& config) {
  const std::vector<pkt::FlowKey> flows = pipeline.take_tlsrec_flows();
  if (flows.empty()) {
    return;
  }
  std::string script;
  for (const pkt::FlowKey& key : flows) {
    char address[INET6_ADDRSTRLEN] = {};
    const char* set = "tlsrec_flows4";
    const void* source = key.src.data();
    if (key.version == pkt::IpVersion::v4) {
      if (::inet_ntop(AF_INET, source, address, sizeof(address)) == nullptr) {
        continue;
      }
    } else {
      set = "tlsrec_flows6";
      if (::inet_ntop(AF_INET6, source, address, sizeof(address)) == nullptr) {
        continue;
      }
    }
    script.append("add element inet ");
    script.append(config.table);
    script.append(" ");
    script.append(set);
    script.append(" { ");
    script.append(address);
    script.append(" . ");
    script.append(str::from_u64(key.sport));
    script.append(" }\n");
  }
  if (script.empty()) {
    return;
  }
  const auto registered = nfq::nft_run(script);
  if (!registered) {
    log_warn(log::Sub::nft, log::Event::nfq_error,
             "cannot register tlsrec flow in nftables: " + registered.error().message);
  }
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

int run_daemon(const cfg::CompiledConfig& compiled, const DaemonOptions& options) {
  const cfg::Config& config = compiled.cfg;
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
  std::unique_ptr<capture::Capture> capture;
  if (!options.capture_path.empty()) {
    capture::CaptureConfig capture_config;
    capture_config.pcap_path = options.capture_path;
    capture_config.ring_capacity = options.capture_ring;
    capture_config.policy.only_decisions = options.capture_only_decisions;
    auto opened = capture::Capture::open(capture_config);
    if (opened.has_value()) {
      capture = std::move(*opened);
      log_info(log::Sub::app, log::Event::daemon_stats, "capture enabled",
               {{"pcap", capture->pcap_path()}, {"ring", str::from_u64(options.capture_ring)}});
    } else {
      log_warn(log::Sub::app, log::Event::daemon_stats,
               "capture disabled: " + opened.error().message);
    }
  }

  engine::PipelineOptions pipeline_options;
  pipeline_options.desync_enabled = emitter.has_value();
  engine::Pipeline pipeline(compiled, pipeline_options);
  Decider decider{&pipeline, capture != nullptr ? capture.get() : nullptr};
  auto queue = nfq::Nfq::open(config, k_queue_maxlen, &decide, &decider);
  if (!queue) {
    log_err(log::Sub::nfq, log::Event::nfq_error, queue.error().message);
    return exit_code(queue.error().code);
  }

  const auto applied = nfq::nft_run(nfq::render_ruleset(config));
  if (!applied) {
    log_err(log::Sub::nft, log::Event::nft_install_failed, applied.error().message);
    return exit_code(applied.error().code);
  }
  const std::string socket_path = ctl_socket_path();
  auto ctl_fd = ctl_listen(socket_path);
  if (!ctl_fd) {
    log_warn(log::Sub::app, log::Event::daemon_ready,
             "control socket unavailable: " + ctl_fd.error().message,
             {{"hint", "'kestrel status'/'kestrel dump' will not work"}});
  } else {
    log_info(log::Sub::app, log::Event::daemon_ready, "control socket ready",
             {{"socket", socket_path}});
  }
  const std::uint64_t started_ms = time::monotonic_ms();
  app::CtlContext ctl_context;
  ctl_context.pipeline = &pipeline;
  ctl_context.queue = (*queue).get();
  ctl_context.capture = capture != nullptr ? capture.get() : nullptr;
  ctl_context.started_ms = started_ms;
  ctl_context.socket_path = socket_path;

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
    pollfd descriptors[3] = {};
    descriptors[0].fd = (*queue)->fd();
    descriptors[0].events = POLLIN;
    descriptors[1].fd = signals.fd();
    descriptors[1].events = POLLIN;
    descriptors[2].fd = ctl_fd.has_value() ? *ctl_fd : -1;
    descriptors[2].events = POLLIN;

    const int ready = ::poll(descriptors, 3, k_poll_timeout_ms);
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
        if (capture != nullptr) {
          const auto flushed = capture->flush();
          if (!flushed) {
            log_warn(log::Sub::app, log::Event::daemon_stats, flushed.error().message);
          }
        }
      }
      if (pollin(descriptors[2]) && ctl_fd.has_value()) {
        ctl_serve(*ctl_fd, ctl_context);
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
              if (capture != nullptr) {
                log_info(log::Sub::app, log::Event::signal_received, "SIGUSR2 received",
                         {{"action", "dump blackbox"}});
                dump_blackbox_if_enabled(capture.get());
              } else {
                log_info(log::Sub::app, log::Event::signal_received, "SIGUSR2 received",
                         {{"action", "ignored: capture is disabled"}});
              }
              break;
            default:
              break;
          }
        }
      }
    }
    register_tlsrec_flows(pipeline, config);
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

  if (options.flush_conntrack) {
    const auto flushed = nfq::flush_conntrack();
    if (!flushed) {
      log_warn(log::Sub::nft, log::Event::conntrack_flush_failed,
               "conntrack flush failed: " + flushed.error().message);
    } else {
      log_info(log::Sub::nft, log::Event::conntrack_flushed,
               "conntrack entries flushed on shutdown");
    }
  }

  if (capture != nullptr) {
    const auto flushed = capture->flush();
    if (!flushed) {
      log_warn(log::Sub::app, log::Event::daemon_stats, flushed.error().message);
    }
    dump_blackbox_if_enabled(capture.get());
  }
  if (ctl_fd.has_value()) {
    ::close(*ctl_fd);
    ::unlink(socket_path.c_str());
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
