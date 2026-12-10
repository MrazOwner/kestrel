#pragma once

#include <cstdint>
#include <string>

namespace kestrel::time {

// Local wall-clock timestamp in RFC 3339 form with a numeric offset,
// e.g. "2026-12-10T16:12:03+05:00".
[[nodiscard]] std::string rfc3339_now();

// Monotonic milliseconds since an arbitrary epoch. Used for timers (HOLD
// deadlines, flow eviction) so wall-clock jumps cannot break them.
[[nodiscard]] std::uint64_t monotonic_ms();

}  // namespace kestrel::time
