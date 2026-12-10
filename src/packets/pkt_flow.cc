#include "packets/pkt_flow.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

#include "packets/pkt_ipv4.h"
#include "packets/pkt_ipv6.h"
#include "packets/pkt_tcp.h"
#include "packets/pkt_udp.h"
#include "util/str.h"

namespace kestrel::pkt {

namespace {

void append_ipv4(std::string& out, const std::array<std::uint8_t, 16>& address) {
  for (std::size_t i = 0; i < 4; ++i) {
    if (i != 0) {
      out.push_back('.');
    }
    out.append(str::from_u64(address[i]));
  }
}

void append_ipv6(std::string& out, const std::array<std::uint8_t, 16>& address) {
  for (std::size_t group = 0; group < 8; ++group) {
    if (group != 0) {
      out.push_back(':');
    }
    const std::uint32_t value = (static_cast<std::uint32_t>(address[group * 2]) << 8u) |
                                static_cast<std::uint32_t>(address[group * 2 + 1]);
    // Bare hex, no compression: unambiguous and cheap.
    static constexpr char k_hex[] = "0123456789abcdef";
    for (int shift = 12; shift >= 0; shift -= 4) {
      out.push_back(k_hex[(value >> static_cast<unsigned>(shift)) & 0x0Fu]);
    }
  }
}

}  // namespace

Result<FlowKey> flow_key(const PktView& view) {
  if (!view.has_l4()) {
    return fail(Err::runtime, "flow: packet has no L4 header");
  }

  FlowKey key;
  key.version = view.version;
  key.protocol = view.protocol;

  if (view.version == IpVersion::v4) {
    const auto src = ipv4_src(view.bytes);
    const auto dst = ipv4_dst(view.bytes);
    if (src.size() != 4 || dst.size() != 4) {
      return fail(Err::runtime, "flow: malformed IPv4 addresses");
    }
    std::copy(src.begin(), src.end(), key.src.begin());
    std::copy(dst.begin(), dst.end(), key.dst.begin());
  } else {
    const auto src = ipv6_src(view.bytes);
    const auto dst = ipv6_dst(view.bytes);
    if (src.size() != 16 || dst.size() != 16) {
      return fail(Err::runtime, "flow: malformed IPv6 addresses");
    }
    std::copy(src.begin(), src.end(), key.src.begin());
    std::copy(dst.begin(), dst.end(), key.dst.begin());
  }

  if (view.l4 == L4Proto::tcp) {
    const auto tcp = tcp_parse(view.l4_bytes(), view.l3_len - view.l4_offset);
    if (!tcp) {
      return std::unexpected(tcp.error());
    }
    key.sport = tcp->src_port;
    key.dport = tcp->dst_port;
  } else if (view.l4 == L4Proto::udp) {
    const auto udp = udp_parse(view.l4_bytes(), view.l3_len - view.l4_offset);
    if (!udp) {
      return std::unexpected(udp.error());
    }
    key.sport = udp->src_port;
    key.dport = udp->dst_port;
  }

  return key;
}

FlowKey reversed(const FlowKey& key) {
  FlowKey reverse = key;
  reverse.src = key.dst;
  reverse.dst = key.src;
  reverse.sport = key.dport;
  reverse.dport = key.sport;
  return reverse;
}

std::uint64_t flow_hash(const FlowKey& key) {
  std::uint64_t hash = 1469598103934665603ULL;
  const auto mix = [&hash](std::uint8_t byte) {
    hash ^= byte;
    hash *= 1099511628211ULL;
  };
  mix(static_cast<std::uint8_t>(key.version));
  for (const std::uint8_t byte : key.src) {
    mix(byte);
  }
  for (const std::uint8_t byte : key.dst) {
    mix(byte);
  }
  mix(static_cast<std::uint8_t>(key.sport >> 8u));
  mix(static_cast<std::uint8_t>(key.sport & 0xFFu));
  mix(static_cast<std::uint8_t>(key.dport >> 8u));
  mix(static_cast<std::uint8_t>(key.dport & 0xFFu));
  mix(key.protocol);
  return hash;
}

std::string flow_text(const FlowKey& key) {
  std::string out;
  if (key.version == IpVersion::v4) {
    append_ipv4(out, key.src);
  } else {
    append_ipv6(out, key.src);
  }
  out.push_back(':');
  out.append(str::from_u64(key.sport));
  out.append(" -> ");
  if (key.version == IpVersion::v4) {
    append_ipv4(out, key.dst);
  } else {
    append_ipv6(out, key.dst);
  }
  out.push_back(':');
  out.append(str::from_u64(key.dport));
  if (key.protocol == static_cast<std::uint8_t>(L4Proto::tcp)) {
    out.append(" tcp");
  } else if (key.protocol == static_cast<std::uint8_t>(L4Proto::udp)) {
    out.append(" udp");
  } else {
    out.append(" proto=");
    out.append(str::from_u64(key.protocol));
  }
  return out;
}

}  // namespace kestrel::pkt
