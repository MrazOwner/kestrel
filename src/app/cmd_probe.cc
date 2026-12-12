#include <array>
#include "app/commands.h"

#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

#include "app/cli_dispatch.h"
#include "configs/cfg_cli.h"
#include "configs/cfg_compile.h"
#include "desync/desync_blob.h"
#include "engine/engine_pipeline.h"
#include "log/log.h"
#include "packets/pkt.h"
#include "packets/pkt_build.h"
#include "util/result.h"
#include "util/str.h"

namespace kestrel::app {

namespace {

void parse_ipv4(std::string_view text, std::array<std::uint8_t, 16>& dst) {
  int part = 0;
  std::size_t position = 0;
  while (position <= text.size() && part < 4) {
    const std::size_t dot = text.find('.', position);
    const std::string_view piece =
        text.substr(position, dot == std::string::npos ? std::string::npos : dot - position);
    const auto value = str::parse_u64(piece);
    dst[part] = static_cast<std::uint8_t>(value.value_or(0) & 0xFFu);
    ++part;
    if (dot == std::string::npos) {
      break;
    }
    position = dot + 1;
  }
}

}  // namespace

int run_probe(int argc, char** argv, const GlobalOpts& /*global*/) {
  std::string host;
  std::string address = "1.1.1.1";
  std::uint16_t port = 443;
  bool json = false;
  std::vector<std::string> rest{"probe"};

  for (int i = 1; i < argc; ++i) {
    const std::string_view argument = argv[i];
    const auto value = [&](std::string_view name) -> std::string {
      if (i + 1 < argc) {
        return std::string(argv[++i]);
      }
      log_err(log::Sub::cli, log::Event::cli_bad_option, std::string(name) + ": missing value");
      return {};
    };
    if (argument == "--host" || argument == "-H") {
      host = value(argument);
      continue;
    }
    if (argument == "--port") {
      port = static_cast<std::uint16_t>(str::parse_u64(value(argument)).value_or(443));
      continue;
    }
    if (argument == "--ip") {
      address = value(argument);
      continue;
    }
    if (argument == "--json") {
      json = true;
      continue;
    }
    if (argument == "--help" || argument == "-h") {
      print_command_help(stdout, "probe");
      return 0;
    }
    rest.emplace_back(argument);
  }
  if (host.empty()) {
    log_err(log::Sub::cli, log::Event::cli_bad_option,
            "probe needs --host <domain> (offline profile check)");
    return exit_code(Err::usage);
  }

  std::vector<char*> raw;
  raw.reserve(rest.size());
  for (std::string& argument : rest) {
    raw.push_back(argument.data());
  }
  const auto parsed = cfg::parse_args(static_cast<int>(raw.size()), raw.data());
  if (!parsed) {
    log_err(log::Sub::cli, log::Event::cli_bad_option, parsed.error().message);
    return exit_code(parsed.error().code);
  }
  const auto base = cfg::load_config(*parsed);
  if (!base) {
    log_err(log::Sub::cfg, log::Event::cfg_compile_failed, base.error().message);
    return exit_code(base.error().code);
  }
  const auto compiled = cfg::compile(*base);
  if (!compiled) {
    log_err(log::Sub::cfg, log::Event::cfg_compile_failed, compiled.error().message);
    return exit_code(compiled.error().code);
  }

  // Synthetic ClientHello for the requested host, no network and no root.
  const std::vector<std::uint8_t> hello = desync::tls_client_hello(host);
  pkt::BuildSpec spec;
  spec.version = pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  parse_ipv4(address, spec.dst);
  spec.sport = 50000;
  spec.dport = port;
  spec.seq = 1000;
  spec.ack = 1;
  spec.flags = 0x18;
  spec.ttl = 64;
  spec.payload = hello;
  const auto packet = pkt::build_tcp(spec);
  if (!packet) {
    log_err(log::Sub::pkt, log::Event::packet_trace, packet.error().message);
    return exit_code(packet.error().code);
  }
  const auto view = pkt::parse(*packet);
  if (!view) {
    log_err(log::Sub::pkt, log::Event::packet_trace, view.error().message);
    return exit_code(view.error().code);
  }

  engine::Pipeline pipeline(*compiled);
  (void)pipeline.on_packet(*view, 1, /*egress=*/true);
  const auto explanation = pipeline.last_explanation();
  if (!explanation.has_value()) {
    std::fputs("reason=none (no strategy decision for this profile)\n", stdout);
    return 0;
  }
  const std::string text =
      json ? engine::format_json(*explanation) : engine::format_text(*explanation);
  std::fwrite(text.data(), 1, text.size(), stdout);
  std::fputc('\n', stdout);
  return 0;
}

}  // namespace kestrel::app
