#pragma once

#include "configs/cfg_layers.h"
#include "util/result.h"

namespace kestrel::cfg {

struct ParsedArgs {
  CliOverrides overrides;
  bool json{false};
  bool dry_run{false};
  bool help{false};
};

// Parses configuration flags of a command. `argc`/`argv` start at the command
// (or subcommand) name; argv[0] is skipped.
[[nodiscard]] Result<ParsedArgs> parse_args(int argc, char** argv);

}  // namespace kestrel::cfg
