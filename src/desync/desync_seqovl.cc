#include "desync/desync_seqovl.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <utility>
#include "packets/pkt_build.h"
#include "packets/pkt_ipv4.h"
#include "packets/pkt_ipv6.h"
#include "packets/pkt_tcp.h"

namespace kestrel::desync {

namespace {

constexpr std::size_t k_max_overlap = 1024;

void fill_pattern(std::vector<std::uint8_t>& out, std::size_t size,
                  std::span<const std::uint8_t> pattern) {
  out.resize(size, 0);
  if (pattern.empty()) {
    return;
  }
  for (std::size_t i = 0; i < size; ++i) {
    out[i] = pattern[i % pattern.size()];
  }
}

}  // namespace

Result<split::Plan> plan_seqovl(const pkt::PktView& view, std::size_t overlap,
                                std::span<const std::uint8_t> pattern) {
  if (view.l4 != pkt::L4Proto::tcp) {
    return fail(Err::runtime, "seqovl: packet is not TCP");
  }
  if (overlap == 0 || overlap > k_max_overlap) {
    return fail(Err::runtime, "seqovl: overlap must be 1..1024");
  }
  if (view.payload_len == 0) {
    return fail(Err::runtime, "seqovl: packet has no payload");
  }
  const auto tcp = pkt::tcp_parse(view.l4_bytes(), view.l3_len - view.l4_offset);
  if (!tcp) {
    return std::unexpected(tcp.error());
  }

  pkt::BuildSpec base;
  base.version = view.version;
  if (view.version == pkt::IpVersion::v4) {
    const auto src = pkt::ipv4_src(view.bytes);
    const auto dst = pkt::ipv4_dst(view.bytes);
    std::copy(src.begin(), src.end(), base.src.begin());
    std::copy(dst.begin(), dst.end(), base.dst.begin());
  } else {
    const auto src = pkt::ipv6_src(view.bytes);
    const auto dst = pkt::ipv6_dst(view.bytes);
    std::copy(src.begin(), src.end(), base.src.begin());
    std::copy(dst.begin(), dst.end(), base.dst.begin());
  }
  base.ttl = view.ttl;
  base.ip_id = view.ip_id;
  base.sport = tcp->src_port;
  base.dport = tcp->dst_port;
  base.ack = tcp->ack;
  base.flags = static_cast<std::uint16_t>((tcp->flags & ~0x0007u) | 0x0018u);
  base.window = tcp->window;

  std::vector<std::uint8_t> prefix;
  fill_pattern(prefix, overlap, pattern);

  pkt::BuildSpec decoy = base;
  decoy.seq = tcp->seq - static_cast<std::uint32_t>(overlap);
  decoy.payload = prefix;
  auto decoy_packet = pkt::build_tcp(decoy);
  if (!decoy_packet) {
    return std::unexpected(decoy_packet.error());
  }

  pkt::BuildSpec real = base;
  real.seq = tcp->seq;
  real.payload = view.payload();
  auto real_packet = pkt::build_tcp(real);
  if (!real_packet) {
    return std::unexpected(real_packet.error());
  }

  split::Plan plan;
  plan.order = split::Order::forward;
  plan.split_offset = 0;
  plan.payload_len = view.payload_len;
  plan.emissions.push_back(split::Emission{std::move(*decoy_packet)});
  plan.emissions.push_back(split::Emission{std::move(*real_packet)});
  return plan;
}

}  // namespace kestrel::desync
