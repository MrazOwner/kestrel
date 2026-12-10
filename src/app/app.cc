#include "app/app.h"

#include <cstdio>
#include <string>

#include "configs/cfg_compile.h"
#include "configs/cfg_dump.h"
#include "log/log.h"
#include "util/result.h"
#include "util/str.h"

namespace kestrel::app {

int run(const cfg::Config& config, bool dry_run) {
  const auto compiled = cfg::compile(config);
  if (!compiled) {
    log_err(log::Sub::cfg, log::Event::cfg_compile_failed, compiled.error().message);
    return exit_code(compiled.error().code);
  }

  if (!dry_run) {
    log_err(log::Sub::app, log::Event::not_implemented,
            "nfqueue backend arrives in phase 1; use --dry-run for now");
    return exit_code(Err::runtime);
  }

  const std::string text = cfg::dump_text(compiled->cfg);
  std::fwrite(text.data(), 1, text.size(), stdout);

  char hash[17] = {};
  std::snprintf(hash, sizeof(hash), "%016llx", static_cast<unsigned long long>(compiled->hash));
  log_info(log::Sub::app, log::Event::dry_run_ok, "configuration compiled",
           {{"hash", hash}, {"schema_version", str::from_u64(compiled->cfg.schema_version)}});
  return 0;
}

}  // namespace kestrel::app
