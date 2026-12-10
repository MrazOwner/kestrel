#include "app/commands.h"

#include <cstdio>

#include "app/cli_dispatch.h"
#include "app/selftest.h"
#include "configs/cfg_cli.h"
#include "configs/cfg_defaults.h"
#include "configs/cfg_layers.h"
#include "log/log.h"
#include "util/result.h"

namespace kestrel::app {

int run_selftest(int argc, char** argv, const GlobalOpts& /*global*/) {
  const auto parsed = cfg::parse_args(argc, argv);
  if (!parsed) {
    log_err(log::Sub::cli, log::Event::cli_bad_option, parsed.error().message);
    return exit_code(parsed.error().code);
  }
  if (parsed->help) {
    print_command_help(stdout, "selftest");
    return 0;
  }
  if (parsed->dry_run) {
    log_err(log::Sub::cli, log::Event::cli_bad_option, "--dry-run is only valid for 'run'");
    return exit_code(Err::usage);
  }

  const cfg::LayeredConfig layered = cfg::apply_cli(cfg::make_default(), parsed->overrides);
  return run_selftest(layered.config);
}

}  // namespace kestrel::app
