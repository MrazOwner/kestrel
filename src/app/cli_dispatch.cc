#include "app/cli_dispatch.h"

#include <array>
#include <cstdio>
#include <string>
#include <string_view>

#include "app/cli_global.h"
#include "app/commands.h"
#include "configs/cfg_model.h"
#include "log/log.h"
#include "util/result.h"

namespace kestrel::app {

namespace {

struct CommandSpec {
  std::string_view name;
  std::string_view summary;
  int (*run)(int, char**, const GlobalOpts&);
};

constexpr std::array<CommandSpec, 11> k_commands = {
    {{"run", "intercept and desync traffic", &run_run},
     {"config", "inspect and validate configuration", &run_config},
     {"doctor", "diagnose the environment", &run_doctor},
     {"selftest", "validate config and ruleset (no kernel changes)", &run_selftest},
     {"explain", "explain the decision for a given packet", &run_explain},
     {"probe", "check the profile for a host without touching the network", &run_probe},
     {"status", "show live daemon status over the control socket", &run_status},
     {"dump", "print the most recent decisions from a running daemon", &run_dump},
     {"test", "check DNS/TCP/TLS reachability for domains", &run_test},
     {"auto", "search the best do value for one strategy", &run_auto},
     {"version", "print version information", &run_version}}};

const CommandSpec* find_command(std::string_view name) {
  for (const CommandSpec& spec : k_commands) {
    if (spec.name == name) {
      return &spec;
    }
  }
  return nullptr;
}

bool wants_help(int argc, char** argv) {
  for (int i = 0; i < argc; ++i) {
    const std::string_view argument = argv[i];
    if (argument == "-h" || argument == "--help") {
      return true;
    }
  }
  return false;
}

}  // namespace

void print_usage(std::FILE* out) {
  std::fputs(
      "usage: kestrel [global options] <command> [options]\n"
      "\n"
      "commands:\n"
      "  run       intercept and desync traffic\n"
      "  config    inspect and validate configuration\n"
      "  doctor    diagnose the environment (capabilities, nftables, nfqueue)\n"
      "  selftest  validate config and ruleset without touching the kernel\n"
      "  explain   explain the decision for a given packet\n"
      "  probe     check which strategy would be used for a host (offline)\n"
      "  status    show live daemon status (control socket)\n"
      "  dump      print recent decisions of a running daemon\n"
      "  test      check DNS/TCP/TLS reachability for domains\n"
      "  auto      search candidate do values for one strategy\n"
      "  version   print version information\n"
      "\n"
      "global options:\n"
      "  -v, -vv          increase log verbosity (debug, trace)\n"
      "  -q, --quiet      only errors\n"
      "  --format=FMT     log format: pretty|plain|json\n"
      "  --log-level=L    log level: err|warn|info|debug|trace\n"
      "  --no-color       disable colors on a tty\n"
      "  --version        print version and exit\n"
      "  --help           print this help and exit\n"
      "\n"
      "run 'kestrel help <command>' for command details.\n"
      "exit codes: 0 ok, 1 usage/config, 2 capabilities, 3 nftables, 4 nfqueue, 5 selftest, "
      "75 runtime\n",
      out);
}

void print_command_help(std::FILE* out, std::string_view command) {
  if (command == "run") {
    std::fputs(
        "usage: kestrel run [--dry-run] [options]\n"
        "\n"
        "Compiles the configuration and starts the desync engine. Use --dry-run to only\n"
        "print the resolved configuration and the nftables ruleset.\n"
        "\n"
        "options:\n"
        "  --dry-run          print the resolved configuration and exit\n"
        "  --table=NAME       nftables table name (default: kestrel)\n"
        "  --queue-out=N      nfqueue number for egress (default: 0)\n"
        "  --queue-in=N       nfqueue number for ingress (default: 1)\n"
        "  --fake-ttl=N       hop limit for fake packets, 1..32 (default: 8)\n"
        "  --fail-closed      drop traffic instead of falling open\n"
        "  --capture=FILE     write an annotated pcapng of queued packets\n"
        "  --capture-ring=N   blackbox ring capacity, 1..4096 (default: 256)\n"
        "  --capture-only-decisions  capture only packets that produced a decision\n"
        "  --flush-conntrack  flush conntrack on shutdown (kills active connections)\n"
        "  --log-level=L      log level: err|warn|info|debug|trace\n"
        "  --log-format=F     log format: pretty|plain|json\n",
        out);
    return;
  }
  if (command == "config") {
    std::fputs(
        "usage: kestrel config <check|print|default|schema> [options]\n"
        "\n"
        "subcommands:\n"
        "  check      validate the configuration, print 'ok' and exit 0\n"
        "  print      print the resolved configuration (canonical text)\n"
        "  default    print the built-in default configuration\n"
        "  schema     print the configuration schema\n"
        "\n"
        "options:\n"
        "  --json             machine-readable output\n"
        "  --table=NAME       nftables table name\n"
        "  --queue-out=N      nfqueue number for egress\n"
        "  --queue-in=N       nfqueue number for ingress\n"
        "  --fake-ttl=N       hop limit for fake packets, 1..32\n"
        "  --fail-closed      drop traffic instead of falling open\n"
        "  --log-level=L      log level: err|warn|info|debug|trace\n"
        "  --log-format=F     log format: pretty|plain|json\n",
        out);
    return;
  }
  if (command == "doctor") {
    std::fputs(
        "usage: kestrel doctor [options]\n"
        "\n"
        "Read-only environment diagnostics: configuration, capabilities, network\n"
        "namespace, nftables, nfqueue bindability and kernel socket buffers.\n"
        "Warnings do not fail the command; failures return a non-zero exit code.\n"
        "\n"
        "options:\n"
        "  --json             machine-readable output\n"
        "  --table=NAME       nftables table name\n"
        "  --queue-out=N      nfqueue number for egress\n"
        "  --queue-in=N       nfqueue number for ingress\n",
        out);
    return;
  }
  if (command == "selftest") {
    std::fputs(
        "usage: kestrel selftest [options]\n"
        "\n"
        "Compiles the configuration and parses the generated nftables ruleset\n"
        "with a dry run. Config checks are unprivileged; the nftables dry run\n"
        "needs CAP_NET_ADMIN and is reported as skipped otherwise. No kernel\n"
        "state is changed either way.\n"
        "\n"
        "options:\n"
        "  --table=NAME       nftables table name\n"
        "  --queue-out=N      nfqueue number for egress\n"
        "  --queue-in=N       nfqueue number for ingress\n"
        "  --fake-ttl=N       hop limit for fake packets, 1..32\n",
        out);
    return;
  }
  if (command == "explain") {
    std::fputs(
        "usage: kestrel explain (--hex \"45 00 ...\" | --packet <file>) [--json]\n"
        "\n"
        "Runs one raw IP packet through the decision pipeline and prints why the\n"
        "engine did what it did: reason code, matched host/strategy, emissions count\n"
        "and a hint. No privileges and no kernel state are needed.\n"
        "\n"
        "options:\n"
        "  --hex 'HEX BYTES'  packet bytes as text\n"
        "  --packet <file>    packet bytes from a file (same text format)\n"
        "  --json             machine-readable output\n",
        out);
    return;
  }
  if (command == "probe") {
    std::fputs(
        "usage: kestrel probe --host <domain> [--port N] [--ip A.B.C.D] [--json] [config flags]\n"
        "\n"
        "Builds a synthetic ClientHello for the host, runs one packet through the\n"
        "decision pipeline and prints the matched strategy, reason and plan. No root\n"
        "and no network needed: use it to verify [lists]/[strategy] before running.\n",
        out);
    return;
  }
  if (command == "status") {
    std::fputs(
        "usage: kestrel status [--json]\n"
        "\n"
        "Asks the running daemon for its live state over the control socket\n"
        "(uptime, flows, counters, capture state, queue counters). No root needed.\n",
        out);
    return;
  }
  if (command == "dump") {
    std::fputs(
        "usage: kestrel dump [--last N] [--json]\n"
        "\n"
        "Prints the most recent engine decisions (reason, host, strategy) recorded\n"
        "by the running daemon. This is the same data as `kestrel explain`, but for\n"
        "live traffic instead of one supplied packet.\n",
        out);
    return;
  }
  if (command == "test") {
    std::fputs(
        "usage: kestrel test --config FILE --host HOST | --list FILE [--json] [--timeout-ms N]\n"
        "       kestrel test --baseline --host HOST | --list FILE [--json] [--timeout-ms N]\n"
        "       kestrel test --udp (--config FILE | --baseline) --kind stun|discovery\n"
        "                    --endpoint HOST:PORT [--endpoint ...] [--probes N] [--json]\n"
        "\n"
        "--config FILE tests through the currently running Kestrel and validates FILE.\n"
        "--baseline tests the direct network path and requires Kestrel to be stopped.\n"
        "TCP mode sends a TLS ClientHello. --udp sends STUN Binding requests (--kind stun)\n"
        "or 74-byte Discord IP Discovery requests (--kind discovery) and reports RTT.\n"
        "One host per line in the list; '#' starts a comment. Exit code 0 only when\n"
        "every test got a server response.\n",
        out);
    return;
  }
  if (command == "auto") {
    std::fputs(
        "usage: kestrel auto --config FILE --target strategy.NAME [--db FILE]\n"
        "                    [--provider NAME] [--overlay FILE] [--results FILE] [--top N]\n"
        "                    [--attempts N] [--timeout-ms N] [--dry-run] [--no-apply] [--json]\n"
        "\n"
        "Replaces only do = ... of the target strategy for each candidate from the\n"
        "database, runs a temporary Kestrel with that config, measures TLS handshakes\n"
        "for the database test hosts, and restores the daemon. Needs root. When the\n"
        "host Kestrel is running, auto runs itself in a temporary network namespace;\n"
        "otherwise it starts/stops the temporary daemon directly. Candidates are\n"
        "staged: one quick attempt\n"
        "first, remaining attempts only for candidates that passed. --provider loads\n"
        "examples/strategy/providers/<name>/<target>.json (disabled list, priority\n"
        "overrides, extra candidates) and writes results next to it. By default the\n"
        "best candidate is written to --config (with a .bak backup) when it beats the\n"
        "current strategy; --no-apply only reports, --dry-run validates without\n"
        "running. If the host Kestrel is running (service or foreground), auto\n"
        "automatically runs itself in a temporary network namespace, keeping the\n"
        "host daemon untouched. --isolated forces that mode, --stop-service keeps\n"
        "the old stop/start behavior. --apply-id ID writes that candidate even when\n"
        "it does not beat the current one (useful for long-run RTC tests).\n"
        "Supports test_type=tls_handshake and udp_rtc.\n"
        "RTC databases use --kind stun (STUN over UDP/443) or discovery (Discord IP\n"
        "Discovery); the active Discord voice endpoint is detected from the running\n"
        "call, or pass --rtc-endpoint IP:PORT explicitly.\n",
        out);
    return;
  }
  if (command == "version") {
    std::fputs(
        "usage: kestrel version\n\nPrint version, git revision, build type and config "
        "schema version.\n",
        out);
    return;
  }
}

int dispatch(int argc, char** argv) {
  const auto global = parse_global(argc, argv);
  if (!global) {
    log::bootstrap_error(global.error().message);
    return exit_code(global.error().code);
  }

  if (global->version) {
    return run_version(argc, argv, global->opts);
  }
  if (global->help) {
    print_usage(stdout);
    return 0;
  }

  log::Logger& logger = log::logger();
  logger.configure(global->opts.level, global->opts.format);
  logger.set_color(!global->opts.no_color);

  int index = global->next;
  if (index >= argc) {
    print_usage(stderr);
    log_err(log::Sub::cli, log::Event::cli_no_command, "no command given");
    return exit_code(Err::usage);
  }

  const std::string_view name = argv[index];
  if (name == "help") {
    if (index + 1 >= argc) {
      print_usage(stdout);
      return 0;
    }
    const std::string_view target = argv[index + 1];
    if (find_command(target) == nullptr) {
      log_err(log::Sub::cli, log::Event::cli_unknown_command,
              "unknown command '" + std::string(target) + "' (try 'kestrel --help')");
      return exit_code(Err::usage);
    }
    print_command_help(stdout, target);
    return 0;
  }

  const CommandSpec* command = find_command(name);
  if (command == nullptr) {
    log_err(log::Sub::cli, log::Event::cli_unknown_command,
            "unknown command '" + std::string(name) + "' (try 'kestrel --help')");
    return exit_code(Err::usage);
  }

  if (wants_help(argc - index, argv + index)) {
    print_command_help(stdout, command->name);
    return 0;
  }

  return command->run(argc - index, argv + index, global->opts);
}

}  // namespace kestrel::app
