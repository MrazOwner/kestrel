#pragma once

#include <cstdint>

namespace kestrel::desync {

// Sequence shift used by the badseq layer: a segment this far behind is outside
// the server's receive window, so the server drops it (and DPI still sees the
// decoy data).
inline constexpr std::uint32_t k_badseq_increment = 10'000;

[[nodiscard]] std::uint32_t apply_badseq(std::uint32_t sequence);

}  // namespace kestrel::desync
