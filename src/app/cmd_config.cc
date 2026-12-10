#include "app/commands.h"

#include <cstdio>
#include <string>
#include <string_view>

#include "app/cli_dispatch.h"
#include "configs/cfg_cli.h"
#include "configs/cfg_compile.h"
#include "configs/cfg_defaults.h"
#include "configs/cfg_dump.h"
#include "configs/cfg_layers.h"
#include "log/log.h"
#include "util/result.h"

namespace kestrel::app {

int run_config(int argc, char** argv, const GlobalOpts& /*global*/) {
  if (argc < 2) {
    print_command_help(stderr, "config");
    return exit_code(Err::usage);
  }

  const std::string_view subcommand = argv[1];
  const bool known = subcommand == "check" || subcommand == "print" || subcommand == "default" ||
                     subcommand == "schema";
  if (!known) {
    log_err(log::Sub::cli, log::Event::cli_usage,
            "unknown config subcommand '" + std::string(subcommand) +
                "' (expected check|print|default|schema)");
    return exit_code(Err::usage);
  }

  const auto parsed = cfg::parse_args(argc - 1, argv + 1);
  if (!parsed) {
    log_err(log::Sub::cli, log::Event::cli_bad_option, parsed.error().message);
    return exit_code(parsed.error().code);
  }
  if (parsed->help) {
    print_command_help(stdout, "config");
    return 0;
  }
  if (parsed->dry_run) {
    log_err(log::Sub::cli, log::Event::cli_bad_option, "--dry-run is only valid for 'run'");
    return exit_code(Err::usage);
  }

  log::Logger& log = log::logger();
  if (parsed->overrides.log_level.has_value() || parsed->overrides.log_format.has_value()) {
    log.configure(parsed->overrides.log_level.value_or(log.level()),
                  parsed->overrides.log_format.value_or(log.format()));
  }

  cfg::Config config = cfg::make_default();
  if (subcommand != "default") {
    const auto loaded = cfg::load_config(*parsed);
    if (!loaded) {
      log_err(log::Sub::cfg, log::Event::cfg_compile_failed, loaded.error().message);
      return exit_code(loaded.error().code);
    }
    config = cfg::apply_cli(*loaded, parsed->overrides).config;
  }

  if (subcommand == "schema") {
    const std::string schema = cfg::schema_json();
    std::fwrite(schema.data(), 1, schema.size(), stdout);
    return 0;
  }

  if (subcommand == "check") {
    const auto compiled = cfg::compile(config);
    if (!compiled) {
      log_err(log::Sub::cfg, log::Event::cfg_compile_failed, compiled.error().message);
      return exit_code(compiled.error().code);
    }
    std::printf("ok\n");
    return 0;
  }

  const std::string text = parsed->json ? cfg::dump_json(config) : cfg::dump_text(config);
  std::fwrite(text.data(), 1, text.size(), stdout);
  return 0;
}

}  // namespace kestrel::app
