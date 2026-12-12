#include "nfqueue/conntrack.h"

#include <sys/wait.h>

#include <cstdlib>
#include <string>

namespace kestrel::nfq {

Result<void> flush_conntrack() {
  const int status = std::system("conntrack -F >/dev/null 2>&1");
  if (status == -1) {
    return fail(Err::runtime, "cannot run conntrack -F");
  }
  if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
    return {};
  }
  if (WIFEXITED(status)) {
    return fail(Err::runtime, "conntrack -F failed with status " +
                                  std::to_string(WEXITSTATUS(status)) +
                                  " (is conntrack-tools installed?)");
  }
  return fail(Err::runtime, "conntrack -F was terminated by a signal");
}

}  // namespace kestrel::nfq
