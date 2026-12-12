#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include "l7/l7.h"

namespace kestrel::l7 {

// Classifies a UDP payload: STUN (RFC 5389 magic cookie), RTP (version 2
// header) or plain UDP. Used for Discord voice/STUN strategies so that
// UDP/443 STUN is not confused with QUIC.
[[nodiscard]] Proto classify_udp(std::span<const std::uint8_t> payload);

}  // namespace kestrel::l7
