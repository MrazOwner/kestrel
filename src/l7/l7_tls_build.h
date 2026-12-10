#pragma once

#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "util/result.h"

namespace kestrel::l7 {

// Builds a fake ClientHello from the real one captured from the flow:
//   * ClientRandom is always re-randomized (so DPI cannot correlate the copies);
//   * SessionID is re-randomized unless `dupsid` (then it is kept as-is);
//   * when `sni` is non-empty the server_name value is replaced and the record,
//     handshake, extensions and SNI lengths are recalculated with hard bounds
//     checks. Empty `sni` keeps the real SNI (useful for ECH flows).
// `real_stream` must contain one complete TLS handshake record with a
// ClientHello. Returns an error for truncated/inconsistent input.
[[nodiscard]] Result<std::vector<std::uint8_t>> build_fake_client_hello(
    std::span<const std::uint8_t> real_stream, std::string_view sni, bool dupsid,
    std::size_t pad_bytes = 0);

}  // namespace kestrel::l7
