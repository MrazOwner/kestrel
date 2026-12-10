#include "engine/engine_shield.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "packets/pkt_tcp.h"
#include "util/bytes.h"

namespace kestrel::engine {

namespace {

constexpr std::uint8_t k_proto_icmp = 1;
constexpr std::uint8_t k_proto_tcp = 6;
constexpr std::uint8_t k_proto_icmpv6 = 58;

// Extracts a flow key and TCP sequence number out of a quoted packet (the
// original packet embedded in an ICMP error).
bool quoted_match(std::span<const std::uint8_t> quoted, const Shield::Expectation& expectation) {
  // The quoted packet is truncated by design (typically 8 bytes of TCP), so the
  // IP total length must NOT be validated here: parse the header manually.
  if (quoted.size() < 20) {
    return false;
  }
  const std::uint8_t version = static_cast<std::uint8_t>(quoted[0] >> 4u);
  std::size_t l4_offset = 0;
  std::uint8_t protocol = 0;
  std::span<const std::uint8_t> src;
  std::span<const std::uint8_t> dst;

  if (version == 4) {
    const std::size_t header_len = static_cast<std::size_t>(quoted[0] & 0x0Fu) * 4u;
    if (header_len < 20 || quoted.size() < header_len + 8) {
      return false;
    }
    l4_offset = header_len;
    protocol = quoted[9];
    src = quoted.subspan(12, 4);
    dst = quoted.subspan(16, 4);
  } else if (version == 6) {
    if (quoted.size() < 40 + 8) {
      return false;
    }
    l4_offset = 40;
    protocol = quoted[6];
    src = quoted.subspan(8, 16);
    dst = quoted.subspan(24, 16);
  } else {
    return false;
  }

  if (protocol != k_proto_tcp) {
    return false;
  }

  const std::uint16_t sport = bytes::load_be16(quoted.data() + l4_offset);
  const std::uint16_t dport = bytes::load_be16(quoted.data() + l4_offset + 2);
  const std::uint32_t seq = bytes::load_be32(quoted.data() + l4_offset + 4);

  pkt::FlowKey key;
  key.version = version == 4 ? pkt::IpVersion::v4 : pkt::IpVersion::v6;
  std::copy(src.begin(), src.end(), key.src.begin());
  std::copy(dst.begin(), dst.end(), key.dst.begin());
  key.sport = sport;
  key.dport = dport;
  key.protocol = k_proto_tcp;

  if (!(key == expectation.key)) {
    return false;
  }
  const auto relative_seq = static_cast<std::int32_t>(seq - expectation.seq);
  return relative_seq >= 0 && static_cast<std::size_t>(relative_seq) < expectation.length;
}

}  // namespace

Shield::Shield(std::size_t max_entries) : max_entries_(max_entries == 0 ? 1 : max_entries) {}

void Shield::arm(const pkt::FlowKey& key, std::uint32_t fake_seq, std::size_t length,
                 std::uint64_t now_ms, std::uint64_t ttl_ms) {
  if (entries_.size() >= max_entries_) {
    entries_.erase(entries_.begin());
  }
  Expectation expectation;
  expectation.key = key;
  expectation.seq = fake_seq;
  expectation.length = length;
  expectation.expires_ms = now_ms + ttl_ms;
  entries_.push_back(expectation);
}

bool Shield::should_drop(const pkt::PktView& view, std::uint64_t now_ms) {
  if (view.protocol == k_proto_icmp || view.protocol == k_proto_icmpv6) {
    // ICMP header (8 bytes) followed by the quoted original packet.
    const std::size_t quoted_offset = view.l4_offset + 8;
    if (quoted_offset > view.l3_len) {
      return false;
    }
    const std::span<const std::uint8_t> quoted(view.bytes.data() + quoted_offset,
                                               view.l3_len - quoted_offset);
    for (const Expectation& expectation : entries_) {
      if (now_ms > expectation.expires_ms) {
        continue;
      }
      if (quoted_match(quoted, expectation)) {
        return true;
      }
    }
    return false;
  }

  if (view.l4 != pkt::L4Proto::tcp) {
    return false;
  }
  const auto tcp = pkt::tcp_parse(view.l4_bytes(), view.l3_len - view.l4_offset);
  if (!tcp || !pkt::has_flag(tcp->flags, pkt::TcpFlag::rst)) {
    return false;
  }
  const auto inbound = pkt::flow_key(view);
  if (!inbound) {
    return false;
  }
  const pkt::FlowKey flow = pkt::reversed(*inbound);
  for (const Expectation& expectation : entries_) {
    if (now_ms <= expectation.expires_ms && flow == expectation.key) {
      return true;
    }
  }
  return false;
}

bool Shield::leak_detected(const pkt::PktView& view) {
  if (view.l4 != pkt::L4Proto::tcp) {
    return false;
  }
  const auto tcp = pkt::tcp_parse(view.l4_bytes(), view.l3_len - view.l4_offset);
  if (!tcp || !pkt::has_flag(tcp->flags, pkt::TcpFlag::ack)) {
    return false;
  }
  const auto inbound = pkt::flow_key(view);
  if (!inbound) {
    return false;
  }
  const pkt::FlowKey flow = pkt::reversed(*inbound);
  for (const Expectation& expectation : entries_) {
    if (flow != expectation.key) {
      continue;
    }
    // An ACK covering the fake's last byte means the server accepted it.
    const auto covered = static_cast<std::int32_t>(tcp->ack - expectation.seq);
    if (covered >= static_cast<std::int32_t>(expectation.length)) {
      return true;
    }
  }
  return false;
}

void Shield::expire(std::uint64_t now_ms) {
  std::size_t write = 0;
  for (std::size_t read = 0; read < entries_.size(); ++read) {
    if (now_ms > entries_[read].expires_ms) {
      continue;
    }
    if (write != read) {
      entries_[write] = entries_[read];
    }
    ++write;
  }
  entries_.resize(write);
}

}  // namespace kestrel::engine
