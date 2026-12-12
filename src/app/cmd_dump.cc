#include "app/commands.h"

#include <cstddef>
#include <cstdio>
#include <string>

#include "app/cli_dispatch.h"
#include "app/ctl.h"
#include "log/log.h"
#include "util/result.h"
#include "util/str.h"

namespace kestrel::app {

int run_dump(int argc, char** argv, const GlobalOpts& /*global*/) {
  std::size_t last = 20;
  bool json = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view argument = argv[i];
    if (argument == "--json") {
      json = true;
      continue;
    }
    if (argument == "--help" || argument == "-h") {
      print_command_help(stdout, "dump");
      return 0;
    }
    if (argument == "--last") {
      if (i + 1 >= argc) {
        log_err(log::Sub::cli, log::Event::cli_bad_option, "--last: missing value");
        return exit_code(Err::usage);
      }
      ++i;
      const auto value = str::parse_u64(argv[i]);
      if (!value.has_value() || *value == 0 || *value > 1000) {
        log_err(log::Sub::cli, log::Event::cli_bad_option, "--last: expected 1..1000");
        return exit_code(Err::usage);
      }
      last = static_cast<std::size_t>(*value);
      continue;
    }
    log_err(log::Sub::cli, log::Event::cli_bad_option,
            "unknown dump option '" + std::string(argument) + "'");
    return exit_code(Err::usage);
  }

  const std::string path = ctl_client_socket_path();
  std::string command = "dump " + str::from_u64(last);
  if (json) {
    command += " json";
  }
  const auto response = ctl_request(path, command);
  if (!response) {
    log_err(log::Sub::cli, log::Event::cli_bad_option,
            "kestrel is not running: " + response.error().message,
            {{"socket", path}, {"hint", "start it with 'systemctl start kestrel'"}});
    return exit_code(Err::io);
  }
  std::fwrite(response->data(), 1, response->size(), stdout);
  return 0;
}

}  // namespace kestrel::app
