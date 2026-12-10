#include "packets/pkt.h"

#include <cstddef>
#include <cstdint>
#include <span>

#include "packets/pkt_ipv4.h"
#include "packets/pkt_ipv6.h"
#include "packets/pkt_tcp.h"
#include "packets/pkt_udp.h"

namespace kestrel::pkt {

namespace {

Result<void> fill_l4(PktView& view, std::size_t ip_payload_len) {
  if (ip_payload_len == 0) {
    view.l4 = L4Proto::other;
    view.payload_offset = view.l3_len;
    view.payload_len = 0;
    return {};
  }
  const std::span<const std::uint8_t> l4 = view.bytes.subspan(view.l4_offset, ip_payload_len);

  if (view.protocol == static_cast<std::uint8_t>(L4Proto::tcp)) {
    const auto tcp = tcp_parse(l4, ip_payload_len);
    if (!tcp) {
      return std::unexpected(tcp.error());
    }
    view.l4 = L4Proto::tcp;
    view.payload_offset = view.l4_offset + tcp->header_len;
    view.payload_len = tcp->payload_len;
    return {};
  }
  if (view.protocol == static_cast<std::uint8_t>(L4Proto::udp)) {
    const auto udp = udp_parse(l4, ip_payload_len);
    if (!udp) {
      return std::unexpected(udp.error());
    }
    view.l4 = L4Proto::udp;
    view.payload_offset = view.l4_offset + k_udp_header;
    view.payload_len = udp->payload_len;
    return {};
  }

  view.l4 = L4Proto::other;
  view.payload_offset = view.l4_offset;
  view.payload_len = ip_payload_len;
  return {};
}

}  // namespace

Result<PktView> parse(std::span<const std::uint8_t> packet) {
  if (packet.empty()) {
    return fail(Err::runtime, "pkt: empty packet");
  }
  const std::uint8_t version = static_cast<std::uint8_t>(packet[0] >> 4u);

  PktView view;
  view.bytes = packet;

  if (version == 4) {
    const auto info = ipv4_parse(packet);
    if (!info) {
      return std::unexpected(info.error());
    }
    view.version = IpVersion::v4;
    view.l3_len = info->total_length;
    view.l4_offset = info->header_len;
    view.protocol = info->protocol;
    view.ttl = info->ttl;
    view.ip_id = info->id;
    view.fragmented = info->fragmented();

    if (info->fragment_offset != 0) {
      // Non-first fragment: the L4 header is not here.
      view.l4 = L4Proto::other;
      view.l4_offset = k_no_offset;
      view.payload_offset = view.l3_len;
      view.payload_len = 0;
      return view;
    }
    const auto filled = fill_l4(view, info->total_length - info->header_len);
    if (!filled) {
      return std::unexpected(filled.error());
    }
    return view;
  }

  if (version == 6) {
    const auto info = ipv6_parse(packet);
    if (!info) {
      return std::unexpected(info.error());
    }
    view.version = IpVersion::v6;
    view.l3_len = k_ipv6_header + info->payload_length;
    view.l4_offset = info->l4_offset;
    view.protocol = info->next_header;
    view.ttl = info->hop_limit;
    view.fragmented = info->fragmented;

    if (!info->has_l4) {
      view.l4 = L4Proto::other;
      view.l4_offset = k_no_offset;
      view.payload_offset = view.l3_len;
      view.payload_len = 0;
      return view;
    }
    const std::size_t ip_payload_len = view.l3_len - view.l4_offset;
    const auto filled = fill_l4(view, ip_payload_len);
    if (!filled) {
      return std::unexpected(filled.error());
    }
    return view;
  }

  return fail(Err::runtime, "pkt: unsupported IP version");
}

}  // namespace kestrel::pkt
