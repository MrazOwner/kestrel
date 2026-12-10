#pragma once

#include <cstdint>
#include <span>

#include "util/result.h"

namespace kestrel::pkt {

// Recomputes every checksum a mutated packet needs: IPv4 header checksum and
// the L4 checksum (TCP/UDP, IPv4/IPv6). The kernel never fixes these after an
// nfqueue verdict, so any mutation must end with this call.
[[nodiscard]] Result<void> recompute_checksums(std::span<std::uint8_t> packet);

// In-place TTL / hop-limit update (recomputes the IPv4 header checksum).
[[nodiscard]] Result<void> set_ttl(std::span<std::uint8_t> packet, std::uint8_t ttl);

// In-place TCP sequence number update. Call recompute_checksums afterwards.
[[nodiscard]] Result<void> set_tcp_seq(std::span<std::uint8_t> packet, std::uint32_t seq);

}  // namespace kestrel::pkt
