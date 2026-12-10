#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "packets/pkt.h"
#include "split/split.h"
#include "util/result.h"

namespace kestrel::desync {

// Sequence-overlap technique: a prefix segment carrying `overlap` decoy bytes at
// seq = original_seq - overlap, followed by the real payload. DPI that tracks
// sequence space loses the stream; the server discards the prefix (old data).
[[nodiscard]] Result<split::Plan> plan_seqovl(const pkt::PktView& view, std::size_t overlap,
                                              std::span<const std::uint8_t> pattern);

}  // namespace kestrel::desync
