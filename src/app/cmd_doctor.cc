#include "app/commands.h"

#include <cstdio>

#include "app/cli_dispatch.h"
#include "app/doctor.h"
#include "configs/cfg_cli.h"
#include "configs/cfg_defaults.h"
#include "configs/cfg_layers.h"
#include "log/log.h"
#include "util/result.h"
#include "util/str.h"

namespace kestrel::app {

int run_doctor(int argc, char** argv, const GlobalOpts& /*global*/) {
  const auto parsed = cfg::parse_args(argc, argv);
  if (!parsed) {
    log_err(log::Sub::cli, log::Event::cli_bad_option, parsed.error().message);
    return exit_code(parsed.error().code);
  }
  if (parsed->help) {
    print_command_help(stdout, "doctor");
    return 0;
  }
  if (parsed->dry_run) {
    log_err(log::Sub::cli, log::Event::cli_bad_option, "--dry-run is only valid for 'run'");
    return exit_code(Err::usage);
  }

  const cfg::LayeredConfig layered = cfg::apply_cli(cfg::make_default(), parsed->overrides);
  const DoctorReport report = run_doctor(layered.config);
  print_doctor(report, parsed->json);

  const int code = doctor_exit_code(report);
  log_debug(log::Sub::app, log::Event::doctor_report, "doctor finished",
            {{"exit_code", str::from_u64(static_cast<std::uint64_t>(code))}});
  return code;
}

}  // namespace kestrel::app
