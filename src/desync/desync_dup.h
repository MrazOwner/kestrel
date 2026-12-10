#pragma once

#include <cstdint>

#include "packets/pkt.h"
#include "split/split.h"
#include "util/result.h"

namespace kestrel::desync {

// Duplicate technique: the same segment is sent `count` times; all but the last
// copy carry TTL=1, so DPI receives duplicates while the server sees one copy.
[[nodiscard]] Result<split::Plan> plan_dup(const pkt::PktView& view, unsigned count);

}  // namespace kestrel::desync
