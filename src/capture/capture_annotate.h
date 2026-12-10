#pragma once

#include <string>
#include <string_view>

#include "engine/engine_explain.h"

namespace kestrel::capture {

// pcapng packet comment: direction, reason code and decision context. This is
// what makes a captured file useful in Wireshark and in `kestrel dump`.
[[nodiscard]] std::string annotate(bool egress, const engine::Explanation& decision);

// Same, for packets without a recorded decision.
[[nodiscard]] std::string annotate(bool egress, std::string_view detail);

}  // namespace kestrel::capture
