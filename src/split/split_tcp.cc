#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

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
