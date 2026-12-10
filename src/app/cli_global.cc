#include "app/cli_global.h"

#include <optional>
#include <string>
#include <string_view>

#include "util/str.h"

namespace kestrel::app {

Result<GlobalParse> parse_global(int argc, char** argv) {
  GlobalParse parsed;

  int i = 1;
  for (; i < argc; ++i) {
    const std::string_view argument = argv[i];
    if (argument.empty() || argument.front() != '-') {
      break;
    }
    if (argument == "--help" || argument == "-h") {
      parsed.help = true;
      continue;
    }
    if (argument == "--version" || argument == "-V") {
      parsed.version = true;
      continue;
    }
    if (argument == "-q" || argument == "--quiet") {
      parsed.opts.level = log::Level::err;
      continue;
    }
    if (argument == "-v") {
      parsed.opts.level = log::Level::debug;
      continue;
    }
    if (argument == "-vv") {
      parsed.opts.level = log::Level::trace;
      continue;
    }
    if (argument == "--no-color") {
      parsed.opts.no_color = true;
      continue;
    }
    if (argument == "--") {
      ++i;
      break;
    }

    std::string_view name = argument;
    std::optional<std::string_view> value;
    const std::size_t eq = argument.find('=');
    if (eq != std::string_view::npos) {
      name = argument.substr(0, eq);
      value = argument.substr(eq + 1);
    }

    if (name == "--log-level" || name == "--format" || name == "--log-format") {
      if (!value.has_value()) {
        if (i + 1 >= argc) {
          return fail(Err::usage, std::string(name) + ": missing value");
        }
        ++i;
        value = std::string_view(argv[i]);
      }
      if (name == "--log-level") {
        const auto level = log::parse_level(*value);
        if (!level.has_value()) {
          return fail(Err::usage, "--log-level: expected one of err|warn|info|debug|trace, got \"" +
                                      std::string(*value) + "\"");
        }
        parsed.opts.level = *level;
      } else {
        const auto format = log::parse_format(*value);
        if (!format.has_value()) {
          return fail(Err::usage, "--format: expected one of pretty|plain|json, got \"" +
                                      std::string(*value) + "\"");
        }
        parsed.opts.format = *format;
      }
      continue;
    }

    return fail(Err::usage,
                "unknown global option '" + std::string(argument) + "' (try 'kestrel --help')");
  }

  parsed.next = i;
  return parsed;
}

}  // namespace kestrel::app
