#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

#include <span>
#include "packets/pkt.h"
#include "util/result.h"

namespace kestrel::split {

enum class Order : std::uint8_t { forward = 0, disorder = 1 };

// Structural techniques supported by this module. A strategy step maps to one
// of these; the actual packet construction lives in the matching source file.
enum class Technique : std::uint8_t {
  tcp_split = 0,
  tcp_disorder = 1,
  ip_fragments = 2,
};

struct Emission {
  std::vector<std::uint8_t> bytes;
};

struct Plan {
  std::vector<Emission> emissions;
  Order order{Order::forward};
  std::size_t split_offset{0};
  std::size_t payload_len{0};
};

// One payload slice of a replacement stream.
struct Chunk {
  std::size_t offset{0};
  std::size_t length{0};
};

[[nodiscard]] std::string_view to_string(Order order);
[[nodiscard]] std::string_view to_string(Technique technique);

// Resolves a position spec relative to the TCP payload:
//   abs:N | sni | host | sni+N | sni-N | host+N | host-N
// `sni_offset` is the SNI offset inside the payload (nullopt when the ClientHello
// has no SNI). Returns nullopt for malformed specs or offsets outside (0, len).
// Position markers: abs:N, sni|host[+-N], sni_mid, host_mid, sld[+-N],
// midsld[+-N], endhost[+-N]. sld/midsld need the hostname itself; endhost is
// the position right after the hostname.
[[nodiscard]] std::optional<std::size_t> resolve_position(std::string_view spec,
                                                          std::optional<std::size_t> sni_offset,
                                                          std::size_t payload_len,
                                                          std::size_t sni_len = 0,
                                                          std::string_view host = {});

// Concatenates chunk lists in the requested wire order (disorder sends the
// second part first).
[[nodiscard]] std::vector<Chunk> order_chunks(const std::vector<Chunk>& first,
                                              const std::vector<Chunk>& second, Order order);

// Builds replacement TCP segments for the whole reassembled ClientHello stream
// (multi-split): `cuts` are offsets inside `stream` (sorted, unique), pieces are
// chunked to `max_segment`. With Order::disorder the tail (from `disorder_from`,
// or the whole list when nullopt) is sent first.
[[nodiscard]] Result<Plan> plan_tcp_stream(const pkt::PktView& packet,
                                           std::span<const std::uint8_t> stream,
                                           const std::vector<std::size_t>& cuts, Order order,
                                           std::optional<std::size_t> disorder_from,
                                           std::size_t max_segment = 1200);

// Builds replacement TCP segments for one outgoing data packet. The caller must
// DROP the original: emissions cover the same bytes in the same sequence space.
// Parts larger than `max_segment` are chunked so no raw packet exceeds the MTU.
[[nodiscard]] Result<Plan> plan_tcp_split(const pkt::PktView& view, std::size_t split_offset,
                                          Order order, std::size_t max_segment = 1400);

// Builds two IPv4 fragments covering the original packet. The split point is
// aligned down to an 8-byte boundary; IPv6 fragmentation is a separate phase.
[[nodiscard]] Result<Plan> plan_ip_fragments(const pkt::PktView& view, std::size_t split_offset,
                                             Order order);

// Dispatches to the technique-specific builder.
[[nodiscard]] Result<Plan> plan(const pkt::PktView& view, Technique technique,
                                std::size_t split_offset, Order order);

}  // namespace kestrel::split
