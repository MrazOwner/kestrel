#pragma once

#include <cstdint>
#include <span>
#include <vector>

#include "util/result.h"

namespace kestrel::pkt {

// Recomputes every checksum a mutated packet needs: IPv4 header checksum and
// the L4 checksum (TCP/UDP, IPv4/IPv6). The kernel never fixes these after an
// nfqueue verdict, so any mutation must end with this call.
[[nodiscard]] Result<void> recompute_checksums(std::span<std::uint8_t> packet);

// In-place TTL / hop-limit update (recomputes the IPv4 header checksum).
[[nodiscard]] Result<void> set_ttl(std::span<std::uint8_t> packet, std::uint8_t ttl);

// In-place TCP window size update (recomputes checksums).
[[nodiscard]] Result<void> set_tcp_window(std::span<std::uint8_t> packet, std::uint16_t window);

// Rewrites the MSS option in a SYN packet (inserts one if absent), growing the
// packet and fixing IP/TCP lengths. Recomputes all checksums.
[[nodiscard]] Result<void> set_tcp_mss(std::vector<std::uint8_t>& packet, std::uint16_t mss);

// In-place TCP sequence number update. Call recompute_checksums afterwards.
[[nodiscard]] Result<void> set_tcp_seq(std::span<std::uint8_t> packet, std::uint32_t seq);

// In-place TCP acknowledgment number update. Call recompute_checksums afterwards.
[[nodiscard]] Result<void> set_tcp_ack(std::span<std::uint8_t> packet, std::uint32_t ack);

// Translates SACK block edges that acknowledge client bytes after `rewrite_start`
// by -delta, then recomputes checksums. Used on server->client packets for tlsrec.
[[nodiscard]] Result<void> translate_tcp_sack(std::span<std::uint8_t> packet, std::uint32_t delta,
                                              std::uint32_t rewrite_start);

}  // namespace kestrel::pkt
