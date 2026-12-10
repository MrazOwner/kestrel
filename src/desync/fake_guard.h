#pragma once

#include <cstdint>
#include <span>
#include <string_view>

#include "desync/desync_fake.h"
#include "desync/desync_params.h"
#include "packets/pkt.h"
#include "util/result.h"

namespace kestrel::desync {

// The single gate for fake packets. Every fake must carry at least one
// server-drop layer: a broken L4 checksum, an out-of-window sequence number or
// a TCP MD5 option. If a strategy requests none of them, a broken checksum is
// added automatically (TTL alone is never considered a guarantee).
[[nodiscard]] Result<ApprovedFake> make_fake(const pkt::PktView& original, const FakeParams& params,
                                             std::string_view sni, std::uint8_t default_ttl,
                                             std::span<const std::uint8_t> real_ch = {});

}  // namespace kestrel::desync
