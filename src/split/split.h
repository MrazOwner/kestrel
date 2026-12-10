#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "packets/pkt.h"
#include "util/result.h"

namespace kestrel::split {

enum class Order : std::uint8_t { forward = 0, disorder = 1 };

[[nodiscard]] std::string_view to_string(Order order);

struct Emission {
  std::vector<std::uint8_t> bytes;
};

struct Plan {
  std::vector<Emission> emissions;
  Order order{Order::forward};
  std::size_t split_offset{0};
  std::size_t payload_len{0};
};

// Resolves a position spec relative to the TCP payload:
//   abs:N | sni | host | sni+N | sni-N | host+N | host-N
// `sni_offset` is the SNI offset inside the payload (nullopt when the ClientHello
// has no SNI). Returns nullopt for malformed specs or offsets outside (0, len).
[[nodiscard]] std::optional<std::size_t> resolve_position(std::string_view spec,
                                                          std::optional<std::size_t> sni_offset,
                                                          std::size_t payload_len);

// Builds replacement packets for one outgoing TCP data packet. The caller must
// DROP the original: emissions cover the same bytes in the same sequence space.
// Payload parts larger than `max_segment` are chunked so no raw packet exceeds a
// typical MTU (the engine sends each emission as-is).
[[nodiscard]] Result<Plan> plan_tcp_split(const pkt::PktView& view, std::size_t split_offset,
                                          Order order, std::size_t max_segment = 1400);

}  // namespace kestrel::split
