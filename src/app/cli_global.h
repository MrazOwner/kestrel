#pragma once

#include <string_view>

#include "log/log.h"
#include "util/result.h"

namespace kestrel::app {

struct GlobalOpts {
  log::Level level{log::Level::info};
  log::Format format{log::Format::pretty};
  bool no_color{false};
};

struct GlobalParse {
  GlobalOpts opts;
  int next{1};       // index of the command name in argv
  bool help{false};  // --help / -h seen before the command
  bool version{false};
};

// Parses global options that precede the command name. Stops at the first
// non-option argument (the command). Unknown options are usage errors.
[[nodiscard]] Result<GlobalParse> parse_global(int argc, char** argv);

}  // namespace kestrel::app
