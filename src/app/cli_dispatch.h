#pragma once

#include <cstdio>
#include <string_view>

namespace kestrel::app {

// Entry point: parses global options, dispatches to a command, returns the
// process exit code.
[[nodiscard]] int dispatch(int argc, char** argv);

void print_usage(std::FILE* out);
void print_command_help(std::FILE* out, std::string_view command);

}  // namespace kestrel::app
