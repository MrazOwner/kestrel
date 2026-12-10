#include "app/commands.h"

#include <cstdio>

#include "app/app.h"
#include "app/cli_dispatch.h"
#include "configs/cfg_cli.h"
#include "configs/cfg_defaults.h"
#include "configs/cfg_layers.h"
#include "log/log.h"
#include "util/result.h"

namespace kestrel::app {

int run_run(int argc, char** argv, const GlobalOpts& /*global*/) {
  const auto parsed = cfg::parse_args(argc, argv);
  if (!parsed) {
    log_err(log::Sub::cli, log::Event::cli_bad_option, parsed.error().message);
    return exit_code(parsed.error().code);
  }
  if (parsed->help) {
    print_command_help(stdout, "run");
    return 0;
  }

  log::Logger& log = log::logger();
  if (parsed->overrides.log_level.has_value() || parsed->overrides.log_format.has_value()) {
    log.configure(parsed->overrides.log_level.value_or(log.level()),
                  parsed->overrides.log_format.value_or(log.format()));
  }

  const cfg::LayeredConfig layered = cfg::apply_cli(cfg::make_default(), parsed->overrides);
  return run(layered.config, parsed->dry_run);
}

}  // namespace kestrel::app
