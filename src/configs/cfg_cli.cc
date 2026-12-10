#include "configs/cfg_cli.h"

#include <optional>
#include <string>
#include <string_view>

#include "log/log.h"
#include "util/str.h"

namespace kestrel::cfg {

namespace {

struct Flag {
  std::string_view name;
  std::optional<std::string_view> inline_value;
};

Flag split_flag(std::string_view argument) {
  const std::size_t eq = argument.find('=');
  if (eq == std::string_view::npos) {
    return Flag{argument, std::nullopt};
  }
  return Flag{argument.substr(0, eq), argument.substr(eq + 1)};
}

}  // namespace

Result<ParsedArgs> parse_args(int argc, char** argv) {
  ParsedArgs parsed;

  for (int i = 1; i < argc; ++i) {
    const std::string_view argument = argv[i];
    if (argument == "--json") {
      parsed.json = true;
      continue;
    }
    if (argument == "--dry-run") {
      parsed.dry_run = true;
      continue;
    }
    if (argument == "-h" || argument == "--help") {
      parsed.help = true;
      continue;
    }
    if (argument == "--fail-open") {
      parsed.overrides.fail_open = true;
      continue;
    }
    if (argument == "--fail-closed") {
      parsed.overrides.fail_open = false;
      continue;
    }
    if (argument == "--config") {
      return fail(Err::usage,
                  "--config: config files are not supported yet (v1.1); use CLI flags for now");
    }

    const Flag flag = split_flag(argument);
    const auto value_at = [&](std::string_view option) -> Result<std::string_view> {
      if (flag.inline_value.has_value()) {
        return *flag.inline_value;
      }
      if (i + 1 >= argc) {
        return fail(Err::usage, std::string(option) + ": missing value");
      }
      ++i;
      return std::string_view(argv[i]);
    };

    if (flag.name == "--table") {
      const auto value = value_at(flag.name);
      if (!value) {
        return std::unexpected(value.error());
      }
      parsed.overrides.table = std::string(*value);
      continue;
    }
    if (flag.name == "--queue-out" || flag.name == "--queue-in") {
      const auto value = value_at(flag.name);
      if (!value) {
        return std::unexpected(value.error());
      }
      const auto number = str::parse_u16(*value);
      if (!number.has_value()) {
        return fail(Err::usage, std::string(flag.name) + ": expected a number, got \"" +
                                    std::string(*value) + "\"");
      }
      if (flag.name == "--queue-out") {
        parsed.overrides.queue_out = number.value();
      } else {
        parsed.overrides.queue_in = number.value();
      }
      continue;
    }
    if (flag.name == "--fake-ttl") {
      const auto value = value_at(flag.name);
      if (!value) {
        return std::unexpected(value.error());
      }
      const auto number = str::parse_u16(*value);
      if (!number.has_value() || *number > 0xFFu) {
        return fail(Err::usage,
                    "--fake-ttl: expected a number, got \"" + std::string(*value) + "\"");
      }
      parsed.overrides.fake_ttl = static_cast<std::uint8_t>(*number);
      continue;
    }
    if (flag.name == "--log-level") {
      const auto value = value_at(flag.name);
      if (!value) {
        return std::unexpected(value.error());
      }
      const auto level = log::parse_level(*value);
      if (!level.has_value()) {
        return fail(Err::usage, "--log-level: expected one of err|warn|info|debug|trace, got \"" +
                                    std::string(*value) + "\"");
      }
      parsed.overrides.log_level = level.value();
      continue;
    }
    if (flag.name == "--log-format") {
      const auto value = value_at(flag.name);
      if (!value) {
        return std::unexpected(value.error());
      }
      const auto format = log::parse_format(*value);
      if (!format.has_value()) {
        return fail(Err::usage, "--log-format: expected one of pretty|plain|json, got \"" +
                                    std::string(*value) + "\"");
      }
      parsed.overrides.log_format = format.value();
      continue;
    }

    if (!argument.empty() && argument.front() == '-') {
      return fail(Err::usage,
                  "unknown option '" + std::string(argument) + "' (try 'kestrel help <command>')");
    }
    return fail(Err::usage, "unexpected argument '" + std::string(argument) + "'");
  }

  return parsed;
}

}  // namespace kestrel::cfg
