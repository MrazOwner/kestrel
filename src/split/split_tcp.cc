#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include <optional>
#include <span>
#include "packets/pkt_build.h"
#include "packets/pkt_ipv4.h"
#include "packets/pkt_ipv6.h"
#include "packets/pkt_tcp.h"
#include "split/split.h"

namespace kestrel::split {

namespace {

constexpr unsigned k_flag_fin = 0x001;
constexpr unsigned k_flag_syn = 0x002;
constexpr unsigned k_flag_rst = 0x004;
constexpr unsigned k_flag_ack = 0x010;
constexpr unsigned k_flag_urg = 0x020;

void chunk_range(std::size_t begin, std::size_t end, std::size_t max_segment,
                 std::vector<Chunk>& out) {
  for (std::size_t position = begin; position < end; position += max_segment) {
    const std::size_t length = std::min(max_segment, end - position);
    out.push_back(Chunk{position, length});
  }
}

}  // namespace

Result<Plan> plan_tcp_stream(const pkt::PktView& packet, std::span<const std::uint8_t> stream,
                             const std::vector<std::size_t>& cuts, Order order,
                             std::optional<std::size_t> disorder_from, std::size_t max_segment) {
  if (stream.empty()) {
    return fail(Err::runtime, "split: empty stream");
  }
  if (max_segment == 0) {
    return fail(Err::runtime, "split: max_segment must be positive");
  }
  if (packet.l4 != pkt::L4Proto::tcp) {
    return fail(Err::runtime, "split: packet is not TCP");
  }
  const auto tcp = pkt::tcp_parse(packet.l4_bytes(), packet.l3_len - packet.l4_offset);
  if (!tcp) {
    return std::unexpected(tcp.error());
  }
  std::size_t previous = 0;
  for (const std::size_t cut : cuts) {
    if (cut <= previous || cut >= stream.size()) {
      return fail(Err::runtime, "split: cuts must be sorted and inside the stream");
    }
    previous = cut;
  }

  std::vector<Chunk> pieces;
  std::size_t begin = 0;
  for (const std::size_t cut : cuts) {
    chunk_range(begin, cut, max_segment, pieces);
    begin = cut;
  }
  chunk_range(begin, stream.size(), max_segment, pieces);

  std::vector<Chunk> ordered = pieces;
  if (order == Order::disorder) {
    if (disorder_from.has_value()) {
      std::vector<Chunk> tail;
      std::vector<Chunk> head;
      for (const Chunk& chunk : pieces) {
        (chunk.offset >= *disorder_from ? tail : head).push_back(chunk);
      }
      ordered.clear();
      ordered.insert(ordered.end(), tail.begin(), tail.end());
      ordered.insert(ordered.end(), head.begin(), head.end());
    } else {
      std::reverse(ordered.begin(), ordered.end());
    }
  }

  std::array<std::uint8_t, 16> source{};
  std::array<std::uint8_t, 16> destination{};
  if (packet.version == pkt::IpVersion::v4) {
    const auto src4 = pkt::ipv4_src(packet.bytes);
    const auto dst4 = pkt::ipv4_dst(packet.bytes);
    std::copy(src4.begin(), src4.end(), source.begin());
    std::copy(dst4.begin(), dst4.end(), destination.begin());
  } else {
    const auto src6 = pkt::ipv6_src(packet.bytes);
    const auto dst6 = pkt::ipv6_dst(packet.bytes);
    std::copy(src6.begin(), src6.end(), source.begin());
    std::copy(dst6.begin(), dst6.end(), destination.begin());
  }

  constexpr unsigned k_drop_mask = k_flag_fin | k_flag_syn | k_flag_rst | k_flag_urg;
  const unsigned kept = static_cast<unsigned>(tcp->flags) & ~k_drop_mask;
  const auto flags = static_cast<std::uint16_t>(kept | k_flag_ack);
  const std::span<const std::uint8_t> tcp_options =
      packet.l4_bytes().subspan(pkt::k_tcp_min_header, tcp->header_len - pkt::k_tcp_min_header);

  pkt::BuildSpec base;
  base.version = packet.version;
  base.src = source;
  base.dst = destination;
  base.ttl = packet.ttl;
  base.sport = tcp->src_port;
  base.dport = tcp->dst_port;
  base.ack = tcp->ack;
  base.flags = flags;
  base.window = tcp->window;
  base.tcp_options = tcp_options;

  Plan plan;
  plan.order = order;
  plan.payload_len = stream.size();
  plan.split_offset = cuts.empty() ? 0 : cuts.front();
  plan.emissions.reserve(ordered.size());
  std::uint16_t ip_id = packet.ip_id;
  std::size_t emitted = 0;
  for (const Chunk& chunk : ordered) {
    pkt::BuildSpec spec = base;
    spec.payload = stream.subspan(chunk.offset, chunk.length);
    spec.seq = tcp->seq + static_cast<std::uint32_t>(chunk.offset);
    spec.ip_id = ip_id;
    ip_id = static_cast<std::uint16_t>(ip_id + 1);
    const auto built = pkt::build_tcp(spec);
    if (!built) {
      return std::unexpected(built.error());
    }
    plan.emissions.push_back(Emission{*built});
    emitted += chunk.length;
  }
  if (emitted != stream.size()) {
    return fail(Err::runtime, "split: stream is not fully covered");
  }
  return plan;
}

Result<Plan> plan_tcp_split(const pkt::PktView& view, std::size_t split_offset, Order order,
                            std::size_t max_segment) {
  if (max_segment == 0) {
    return fail(Err::runtime, "split: max_segment must be positive");
  }
  if (view.l4 != pkt::L4Proto::tcp) {
    return fail(Err::runtime, "split: packet is not TCP");
  }
  const auto tcp = pkt::tcp_parse(view.l4_bytes(), view.l3_len - view.l4_offset);
  if (!tcp) {
    return std::unexpected(tcp.error());
  }
  const std::size_t payload_len = view.payload_len;
  if (payload_len == 0) {
    return fail(Err::runtime, "split: packet has no payload");
  }
  if (split_offset == 0 || split_offset >= payload_len) {
    return fail(Err::runtime, "split: offset is outside the payload");
  }

  std::vector<Chunk> first;
  std::vector<Chunk> second;
  chunk_range(0, split_offset, max_segment, first);
  chunk_range(split_offset, payload_len, max_segment, second);
  const std::vector<Chunk> ordered = order_chunks(first, second, order);

  std::array<std::uint8_t, 16> source{};
  std::array<std::uint8_t, 16> destination{};
  if (view.version == pkt::IpVersion::v4) {
    const auto src4 = pkt::ipv4_src(view.bytes);
    const auto dst4 = pkt::ipv4_dst(view.bytes);
    std::copy(src4.begin(), src4.end(), source.begin());
    std::copy(dst4.begin(), dst4.end(), destination.begin());
  } else {
    const auto src6 = pkt::ipv6_src(view.bytes);
    const auto dst6 = pkt::ipv6_dst(view.bytes);
    std::copy(src6.begin(), src6.end(), source.begin());
    std::copy(dst6.begin(), dst6.end(), destination.begin());
  }

  const std::span<const std::uint8_t> tcp_options =
      view.l4_bytes().subspan(pkt::k_tcp_min_header, tcp->header_len - pkt::k_tcp_min_header);

  constexpr unsigned k_drop_mask = k_flag_fin | k_flag_syn | k_flag_rst | k_flag_urg;
  const unsigned kept_flags = static_cast<unsigned>(tcp->flags) & ~k_drop_mask;
  const std::uint16_t flags = static_cast<std::uint16_t>(kept_flags | k_flag_ack);

  pkt::BuildSpec base;
  base.version = view.version;
  base.src = source;
  base.dst = destination;
  base.ttl = view.ttl;
  base.sport = tcp->src_port;
  base.dport = tcp->dst_port;
  base.ack = tcp->ack;
  base.flags = flags;
  base.window = tcp->window;
  base.tcp_options = tcp_options;

  const std::span<const std::uint8_t> payload = view.payload();
  Plan plan;
  plan.order = order;
  plan.split_offset = split_offset;
  plan.payload_len = payload_len;
  plan.emissions.reserve(ordered.size());

  std::size_t emitted_payload = 0;
  std::uint16_t ip_id = view.ip_id;
  for (const Chunk& chunk : ordered) {
    pkt::BuildSpec spec = base;
    spec.payload = payload.subspan(chunk.offset, chunk.length);
    spec.seq = tcp->seq + static_cast<std::uint32_t>(chunk.offset);
    spec.ip_id = ip_id;
    ip_id = static_cast<std::uint16_t>(ip_id + 1);
    const auto packet = pkt::build_tcp(spec);
    if (!packet) {
      return std::unexpected(packet.error());
    }
    plan.emissions.push_back(Emission{*packet});
    emitted_payload += chunk.length;
  }

  if (emitted_payload != payload_len) {
    return fail(Err::runtime, "split: emitted payload does not cover the original");
  }
  return plan;
}

}  // namespace kestrel::split
