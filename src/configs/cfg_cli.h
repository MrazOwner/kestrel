#pragma once

#include <optional>
#include <string>
#include "configs/cfg_layers.h"
#include "util/result.h"

namespace kestrel::cfg {

struct ParsedArgs {
  CliOverrides overrides;
  // Config source: --config file (or KESTREL_CONFIG) and/or --do pipeline.
  std::optional<std::string> config_path;
  std::optional<std::string> do_string;
  bool json{false};
  bool dry_run{false};
  bool help{false};
};

// Parses configuration flags of a command. `argc`/`argv` start at the command
// (or subcommand) name; argv[0] is skipped.
[[nodiscard]] Result<ParsedArgs> parse_args(int argc, char** argv);

// Loads the config source selected by the arguments: --config file, else
// KESTREL_CONFIG, else built-in defaults. --do builds a single CLI strategy from
// the default template and is mutually exclusive with --config.
[[nodiscard]] Result<Config> load_config(const ParsedArgs& args);

}  // namespace kestrel::cfg
