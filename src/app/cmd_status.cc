#include "app/commands.h"

#include <cstdio>
#include <string>

#include "app/cli_dispatch.h"
#include "app/ctl.h"
#include "log/log.h"
#include "util/result.h"
#include "util/str.h"

namespace kestrel::app {

int run_status(int argc, char** argv, const GlobalOpts& /*global*/) {
  bool json = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view argument = argv[i];
    if (argument == "--json") {
      json = true;
      continue;
    }
    if (argument == "--help" || argument == "-h") {
      print_command_help(stdout, "status");
      return 0;
    }
    log_err(log::Sub::cli, log::Event::cli_bad_option,
            "unknown status option '" + std::string(argument) + "'");
    return exit_code(Err::usage);
  }

  const std::string path = ctl_client_socket_path();
  const auto response = ctl_request(path, json ? "status json" : "status");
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
