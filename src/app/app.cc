#include "app/app.h"

#include <cstdio>
#include <string>

#include "app/daemon.h"
#include "configs/cfg_compile.h"
#include "configs/cfg_dump.h"
#include "log/log.h"
#include "nfqueue/nft_rules.h"
#include "util/result.h"
#include "util/str.h"

namespace kestrel::app {

namespace {

void log_hash(const cfg::CompiledConfig& compiled) {
  char hash[17] = {};
  std::snprintf(hash, sizeof(hash), "%016llx", static_cast<unsigned long long>(compiled.hash));
  log_info(log::Sub::app, log::Event::dry_run_ok, "configuration compiled",
           {{"hash", hash}, {"schema_version", str::from_u64(compiled.cfg.schema_version)}});
}

}  // namespace

int run(const cfg::Config& config, bool dry_run, const RunOptions& options) {
  const auto compiled = cfg::compile(config);
  if (!compiled) {
    log_err(log::Sub::cfg, log::Event::cfg_compile_failed, compiled.error().message);
    return exit_code(compiled.error().code);
  }

  if (!dry_run) {
    DaemonOptions daemon_options;
    daemon_options.capture_path = options.capture_path;
    daemon_options.capture_ring = options.capture_ring;
    daemon_options.capture_only_decisions = options.capture_only_decisions;
    daemon_options.flush_conntrack = options.flush_conntrack;
    return run_daemon(*compiled, daemon_options);
  }

  const std::string config_text = cfg::dump_text(compiled->cfg);
  const std::string ruleset = nfq::render_ruleset(compiled->cfg);
  std::fwrite(config_text.data(), 1, config_text.size(), stdout);
  std::fputs("\n--- nftables ruleset ---\n", stdout);
  std::fwrite(ruleset.data(), 1, ruleset.size(), stdout);
  log_hash(*compiled);
  return 0;
}

}  // namespace kestrel::app
