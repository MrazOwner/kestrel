#pragma once

#include "app/cli_global.h"

namespace kestrel::app {

// Command implementations. Each lives in its own cmd_*.cc file; the command
// table in cli_dispatch.cc is the only place where commands are registered.
[[nodiscard]] int run_version(int argc, char** argv, const GlobalOpts& global);
[[nodiscard]] int run_config(int argc, char** argv, const GlobalOpts& global);
[[nodiscard]] int run_run(int argc, char** argv, const GlobalOpts& global);
[[nodiscard]] int run_doctor(int argc, char** argv, const GlobalOpts& global);
[[nodiscard]] int run_selftest(int argc, char** argv, const GlobalOpts& global);
[[nodiscard]] int run_explain(int argc, char** argv, const GlobalOpts& global);
[[nodiscard]] int run_status(int argc, char** argv, const GlobalOpts& global);
[[nodiscard]] int run_probe(int argc, char** argv, const GlobalOpts& global);
[[nodiscard]] int run_dump(int argc, char** argv, const GlobalOpts& global);
[[nodiscard]] int run_test(int argc, char** argv, const GlobalOpts& global);
[[nodiscard]] int run_auto(int argc, char** argv, const GlobalOpts& global);

}  // namespace kestrel::app
