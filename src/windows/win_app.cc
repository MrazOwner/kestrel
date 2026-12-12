#include "app/app.h"

#include <cstdio>
#include <string>

#include "configs/cfg_compile.h"
#include "configs/cfg_dump.h"
#include "log/log.h"
#include "util/result.h"
#include "windows/win_divert.h"

namespace kestrel::app {

int run(const cfg::Config& config, bool dry_run, const RunOptions& options) {
  const auto compiled = cfg::compile(config);
  if (!compiled) {
    log_err(log::Sub::cfg, log::Event::cfg_compile_failed, compiled.error().message);
    return exit_code(compiled.error().code);
  }

  if (dry_run) {
    const std::string config_text = cfg::dump_text(compiled->cfg);
    std::fwrite(config_text.data(), 1, config_text.size(), stdout);
    std::fputs("\n--- windows backend: WinDivert, no nftables ruleset ---\n", stdout);
    std::fputs("profile compiles; run without --dry-run as administrator to intercept.\n", stdout);
    return 0;
  }

  if (!options.capture_path.empty()) {
    std::fprintf(stderr, "kestrel: packet capture is not implemented on Windows yet\n");
    return 75;
  }

  return windows::run_intercept(*compiled);
}

}  // namespace kestrel::app
