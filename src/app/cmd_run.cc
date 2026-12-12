#include "app/commands.h"

#include <cstddef>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

#include "app/app.h"
#include "app/cli_dispatch.h"
#include "configs/cfg_cli.h"
#include "configs/cfg_defaults.h"
#include "configs/cfg_layers.h"
#include "log/log.h"
#include "util/result.h"
#include "util/str.h"

namespace kestrel::app {

namespace {

struct RunFlags {
  std::string capture_path;
  std::size_t capture_ring{256};
  bool capture_only_decisions{false};
  bool flush_conntrack{false};
  std::vector<std::string> rest;
};

// Capture flags are runtime options, not part of the frozen config contract:
// strip them before cfg::parse_args sees the command line.
Result<RunFlags> split_run_flags(int argc, char** argv) {
  RunFlags flags;
  flags.rest.emplace_back("run");
  for (int i = 1; i < argc; ++i) {
    const std::string_view argument = argv[i];
    const auto take_value = [&](std::string_view name) -> Result<std::string> {
      if (i + 1 >= argc) {
        return fail(Err::usage, std::string(name) + ": missing value");
      }
      ++i;
      return std::string(argv[i]);
    };
    if (argument == "--capture") {
      const auto value = take_value("--capture");
      if (!value) {
        return std::unexpected(value.error());
      }
      flags.capture_path = *value;
      continue;
    }
    if (argument == "--capture-ring") {
      const auto value = take_value("--capture-ring");
      if (!value) {
        return std::unexpected(value.error());
      }
      const auto parsed = str::parse_u64(*value);
      if (!parsed.has_value() || *parsed == 0 || *parsed > 4096) {
        return fail(Err::usage, "--capture-ring: expected 1..4096");
      }
      flags.capture_ring = static_cast<std::size_t>(*parsed);
      continue;
    }
    if (argument == "--capture-only-decisions") {
      flags.capture_only_decisions = true;
      continue;
    }
    if (argument == "--flush-conntrack") {
      flags.flush_conntrack = true;
      continue;
    }
    flags.rest.emplace_back(argument);
  }
  return flags;
}

}  // namespace

int run_run(int argc, char** argv, const GlobalOpts& /*global*/) {
  const auto flags = split_run_flags(argc, argv);
  if (!flags) {
    log_err(log::Sub::cli, log::Event::cli_bad_option, flags.error().message);
    return exit_code(flags.error().code);
  }
  std::vector<char*> raw;
  raw.reserve(flags->rest.size());
  for (std::string& argument : const_cast<std::vector<std::string>&>(flags->rest)) {
    raw.push_back(argument.data());
  }
  const auto parsed = cfg::parse_args(static_cast<int>(raw.size()), raw.data());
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

  const auto base = cfg::load_config(*parsed);
  if (!base) {
    log_err(log::Sub::cfg, log::Event::cfg_compile_failed, base.error().message);
    return exit_code(base.error().code);
  }
  const cfg::LayeredConfig layered = cfg::apply_cli(*base, parsed->overrides);
  RunOptions options;
  options.capture_path = flags->capture_path;
  options.capture_ring = flags->capture_ring;
  options.capture_only_decisions = flags->capture_only_decisions;
  options.flush_conntrack = flags->flush_conntrack;
  return run(layered.config, parsed->dry_run, options);
}

}  // namespace kestrel::app
