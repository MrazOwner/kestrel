#pragma once

#include "util/result.h"

namespace kestrel::nfq {

// Best-effort conntrack reset on daemon shutdown. The command is run only when
// the operator explicitly asks for it (kestrel run --flush-conntrack), because
// flushing conntrack kills active connections.
[[nodiscard]] Result<void> flush_conntrack();

}  // namespace kestrel::nfq
