#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "util/result.h"

namespace kestrel::nfq {

// Version of the linked libnftables, injected by CMake.
inline constexpr std::string_view k_libnftables_version = KESTREL_LIBNFTABLES_VERSION;

// Runs an nftables script as a single transaction (semantics of `nft -f`).
// With dry_run the script is parsed and validated but never committed.
// On failure the parser error text is returned as-is, ready for the user.
[[nodiscard]] Result<std::string> nft_run(std::string_view commands, bool dry_run = false);

}  // namespace kestrel::nfq
