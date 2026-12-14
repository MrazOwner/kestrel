#include <windows.h>

#include <cstdio>
#include <string>
#include <string_view>

#include "app/cli_dispatch.h"
#include "app/commands.h"
#include "configs/cfg_cli.h"
#include "configs/cfg_compile.h"
#include "configs/cfg_defaults.h"
#include "configs/cfg_layers.h"
#include "log/log.h"
#include "util/result.h"
#include "windows/win_common.h"

namespace kestrel::app {

namespace {

int compile_profile(int argc, char** argv) {
  const auto parsed = cfg::parse_args(argc, argv);
  if (!parsed) {
    std::fprintf(stderr, "kestrel: %s\n", parsed.error().message.c_str());
    return exit_code(parsed.error().code);
  }
  if (parsed->help) {
    print_command_help(stdout, "selftest");
    return 0;
  }
  const cfg::LayeredConfig layered = cfg::apply_cli(cfg::make_default(), parsed->overrides);
  const auto compiled = cfg::compile(layered.config);
  if (!compiled) {
    std::fprintf(stderr, "kestrel: %s\n", compiled.error().message.c_str());
    return exit_code(compiled.error().code);
  }
  return 0;
}

}  // namespace

int run_status(int argc, char** argv, const GlobalOpts& /*global*/) {
  for (int i = 1; i < argc; ++i) {
    const std::string_view argument = argv[i];
    if (argument == "--help" || argument == "-h") {
      print_command_help(stdout, "status");
      return 0;
    }
  }
  std::fputs("state=unavailable\nhint=status over named pipe is not implemented on Windows yet\n",
             stdout);
  return 75;
}

int run_dump(int argc, char** argv, const GlobalOpts& /*global*/) {
  for (int i = 1; i < argc; ++i) {
    const std::string_view argument = argv[i];
    if (argument == "--help" || argument == "-h") {
      print_command_help(stdout, "dump");
      return 0;
    }
  }
  std::fputs("dump: not implemented on Windows yet\n", stdout);
  return 75;
}

int run_doctor(int argc, char** argv, const GlobalOpts& /*global*/) {
  for (int i = 1; i < argc; ++i) {
    const std::string_view argument = argv[i];
    if (argument == "--help" || argument == "-h") {
      print_command_help(stdout, "doctor");
      return 0;
    }
  }
  const bool admin = windows::is_admin();
  const HMODULE windivert = ::LoadLibraryW(L"WinDivert.dll");
  std::printf("os        windows\n");
  std::printf("admin     %s\n", admin ? "yes" : "no (WinDivert needs administrator rights)");
  std::printf("windivert %s\n",
              windivert != nullptr ? "dll found" : "dll not found next to the exe");
  if (windivert != nullptr) {
    ::FreeLibrary(windivert);
  }
  return admin && windivert != nullptr ? 0 : 2;
}

int run_auto(int argc, char** argv, const GlobalOpts& /*global*/) {
  for (int i = 1; i < argc; ++i) {
    const std::string_view argument = argv[i];
    if (argument == "--help" || argument == "-h") {
      print_command_help(stdout, "auto");
      return 0;
    }
  }
  std::fputs("auto: not implemented on Windows yet\n", stdout);
  return 75;
}

int run_test(int argc, char** argv, const GlobalOpts& /*global*/) {
  for (int i = 1; i < argc; ++i) {
    const std::string_view argument = argv[i];
    if (argument == "--help" || argument == "-h") {
      print_command_help(stdout, "test");
      return 0;
    }
  }
  std::fputs("test: not implemented on Windows yet\n", stdout);
  return 75;
}

int run_selftest(int argc, char** argv, const GlobalOpts& /*global*/) {
  const int rc = compile_profile(argc, argv);
  if (rc == 0) {
    std::fputs("selftest: config compiles; WinDivert checked at run time\n", stdout);
  }
  return rc;
}

}  // namespace kestrel::app
