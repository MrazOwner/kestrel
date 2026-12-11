#include <cstdio>

#include "app/cli_global.h"
#include "configs/cfg_model.h"
#include "kestrel/version.h"

namespace kestrel::app {

int run_version(int /*argc*/, char** /*argv*/, const GlobalOpts& /*global*/) {
  std::printf(
      "kestrel %s\ngit: %s\nbuild: %s\nschema_version: %u\nfeatures: "
      "pass-through+packets+l7-hold+split+fake+ipfrag+ipv6+ttl+dup+seqovl+config-v2+"
      "real-ch+tlsrec+oob+probe+dpi+quic-mvp+quic-crypto+quic-desync+multisplit+wssize+mss+"
      "examples+explain+"
      "capture\n",
      k_version, k_git_hash, k_build_type, cfg::k_schema_version);
  return 0;
}

}  // namespace kestrel::app
