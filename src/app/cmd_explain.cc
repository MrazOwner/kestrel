#include "app/commands.h"

#include <cstdio>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "app/cli_dispatch.h"
#include "configs/cfg_cli.h"
#include "configs/cfg_compile.h"
#include "configs/cfg_defaults.h"
#include "configs/cfg_layers.h"
#include "engine/engine_pipeline.h"
#include "log/log.h"
#include "packets/pkt.h"
#include "util/result.h"
#include "util/str.h"

namespace kestrel::app {

namespace {

struct ExplainArgs {
  std::optional<std::string> hex;
  std::optional<std::string> packet_path;
  bool json{false};
  bool help{false};
};

Result<ExplainArgs> parse_explain_args(int argc, char** argv) {
  ExplainArgs args;
  for (int i = 1; i < argc; ++i) {
    const std::string_view argument = argv[i];
    if (argument == "--help" || argument == "-h") {
      args.help = true;
      continue;
    }
    if (argument == "--json") {
      args.json = true;
      continue;
    }
    const auto value = [&](std::string_view flag) -> Result<std::string> {
      if (argument.size() > flag.size() && argument.rfind(flag, 0) == 0) {
        return std::string(argument.substr(flag.size()));
      }
      if (i + 1 >= argc) {
        return fail(Err::usage, std::string(flag) + ": missing value");
      }
      ++i;
      return std::string(argv[i]);
    };
    if (argument == "--hex" || argument.rfind("--hex=", 0) == 0) {
      const auto hex = value("--hex=");
      if (!hex) {
        return std::unexpected(hex.error());
      }
      args.hex = *hex;
      continue;
    }
    if (argument == "--packet" || argument.rfind("--packet=", 0) == 0) {
      const auto path = value("--packet=");
      if (!path) {
        return std::unexpected(path.error());
      }
      args.packet_path = *path;
      continue;
    }
    return fail(Err::usage, "unknown explain option '" + std::string(argument) +
                                "' (see 'kestrel help explain')");
  }
  return args;
}

}  // namespace

int run_explain(int argc, char** argv, const GlobalOpts& /*global*/) {
  const auto args = parse_explain_args(argc, argv);
  if (!args) {
    log_err(log::Sub::cli, log::Event::cli_bad_option, args.error().message);
    return exit_code(args.error().code);
  }
  if (args->help) {
    print_command_help(stdout, "explain");
    return 0;
  }

  std::string hex_text;
  if (args->hex.has_value()) {
    hex_text = *args->hex;
  } else if (args->packet_path.has_value()) {
    std::ifstream file(*args->packet_path);
    if (!file.is_open()) {
      log_err(log::Sub::cli, log::Event::cli_bad_option,
              "cannot open packet file: " + *args->packet_path);
      return exit_code(Err::usage);
    }
    std::string contents((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    // Accept both plain hex files and golden-fixture style files with a
    // "packet: ..." line.
    const auto packet_line = contents.find("packet:");
    if (packet_line != std::string::npos) {
      const auto end = contents.find('\n', packet_line);
      hex_text = contents.substr(
          packet_line + 7, end == std::string::npos ? std::string::npos : end - (packet_line + 7));
    } else {
      hex_text = std::move(contents);
    }
  } else {
    log_err(log::Sub::cli, log::Event::cli_bad_option,
            "explain needs a packet: --hex \"45 00 ...\" or --packet <file>");
    return exit_code(Err::usage);
  }

  const auto bytes = str::parse_hex(hex_text);
  if (!bytes.has_value() || bytes->empty()) {
    log_err(log::Sub::cli, log::Event::cli_bad_option, "--hex: invalid hex packet");
    return exit_code(Err::usage);
  }

  const auto compiled = cfg::compile(cfg::make_default());
  if (!compiled) {
    log_err(log::Sub::cfg, log::Event::cfg_compile_failed, compiled.error().message);
    return exit_code(compiled.error().code);
  }

  const auto view = pkt::parse(*bytes);
  if (!view) {
    log_err(log::Sub::pkt, log::Event::packet_trace,
            "cannot parse the packet: " + view.error().message);
    return exit_code(Err::runtime);
  }

  engine::Pipeline pipeline(compiled->cfg);
  const engine::Verdict verdict = pipeline.on_packet(*view, 1, /*egress=*/true);
  (void)verdict;
  const auto explanation = pipeline.last_explanation();
  if (!explanation.has_value()) {
    std::fputs("reason=none (the packet produced no decision)\n", stdout);
    return 0;
  }

  const std::string text =
      args->json ? engine::format_json(*explanation) : engine::format_text(*explanation);
  std::fwrite(text.data(), 1, text.size(), stdout);
  std::fputc('\n', stdout);
  return 0;
}

}  // namespace kestrel::app
