#include "app/selftest.h"

#include <cstdio>
#include <string>

#include "app/caps.h"
#include "configs/cfg_compile.h"
#include "configs/cfg_model.h"
#include "nfqueue/nft.h"
#include "nfqueue/nft_rules.h"
#include "util/result.h"
#include "util/str.h"

namespace kestrel::app {

namespace {

void report(const char* status, const std::string& name, const std::string& detail) {
  std::string line;
  line.append(status);
  for (std::size_t i = line.size(); i < 5; ++i) {
    line.push_back(' ');
  }
  line.append(name);
  for (std::size_t i = name.size(); i < 20; ++i) {
    line.push_back(' ');
  }
  line.append(detail);
  line.push_back('\n');
  std::fwrite(line.data(), 1, line.size(), stdout);
}

}  // namespace

int run_selftest(const cfg::Config& config) {
  const auto compiled = cfg::compile(config);
  if (!compiled) {
    report("fail", "config", compiled.error().message);
    return exit_code(Err::selftest);
  }
  report("ok", "config",
         "schema_version=" + str::from_u64(compiled->cfg.schema_version) + ", hash stable");

  const std::string ruleset = nfq::render_ruleset(compiled->cfg);
  if (!has_net_admin()) {
    // libnftables needs CAP_NET_ADMIN even for a dry run: it initializes the
    // kernel cache before parsing rules.
    report("skip", "nftables-dry-run", "CAP_NET_ADMIN is required");
    report("skip", "nftables-cleanup", "CAP_NET_ADMIN is required");
    std::fputs("\nselftest: ok (some checks skipped)\n", stdout);
    return 0;
  }

  const auto parsed = nfq::nft_run(ruleset, /*dry_run=*/true);
  if (!parsed) {
    report("fail", "nftables-dry-run", parsed.error().message);
    return exit_code(Err::selftest);
  }
  report("ok", "nftables-dry-run",
         str::from_u64(ruleset.size()) + " bytes, table '" + compiled->cfg.table + "'");

  const auto removed = nfq::nft_run(nfq::render_destroy(compiled->cfg.table), /*dry_run=*/true);
  if (!removed) {
    report("fail", "nftables-cleanup", removed.error().message);
    return exit_code(Err::selftest);
  }
  report("ok", "nftables-cleanup", "destroy statement parses");

  std::fputs("\nselftest: ok\n", stdout);
  return 0;
}

}  // namespace kestrel::app
