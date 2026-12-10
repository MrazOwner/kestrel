#include "split/split.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "packets/pkt_build.h"
#include "packets/pkt_ipv4.h"
#include "packets/pkt_ipv6.h"
#include "packets/pkt_tcp.h"
#include "util/str.h"

namespace kestrel::split {

std::string_view to_string(Order order) {
  return order == Order::disorder ? "disorder" : "split";
}

namespace {

constexpr unsigned k_flag_fin = 0x001;
constexpr unsigned k_flag_syn = 0x002;
constexpr unsigned k_flag_rst = 0x004;
constexpr unsigned k_flag_ack = 0x010;
constexpr unsigned k_flag_urg = 0x020;

struct Piece {
  std::size_t offset{0};
  std::size_t length{0};
};

std::optional<std::int64_t> parse_delta(std::string_view text) {
  if (text.empty()) {
    return 0;
  }
  bool negative = false;
  if (text.front() == '+' || text.front() == '-') {
    negative = text.front() == '-';
    text.remove_prefix(1);
  }
  const auto value = str::parse_u64(text);
  if (!value.has_value() || *value > 1'000'000u) {
    return std::nullopt;
  }
  const auto delta = static_cast<std::int64_t>(*value);
  return negative ? -delta : delta;
}

void chunk_range(std::size_t begin, std::size_t end, std::size_t max_segment,
                 std::vector<Piece>& out) {
  for (std::size_t position = begin; position < end; position += max_segment) {
    const std::size_t length = std::min(max_segment, end - position);
    out.push_back(Piece{position, length});
  }
}

std::optional<std::size_t> resolve_marker(std::string_view spec, std::string_view marker,
                                          std::optional<std::size_t> sni_offset,
                                          std::size_t payload_len) {
  std::string_view suffix = spec.substr(marker.size());
  const auto delta = parse_delta(suffix);
  if (!delta.has_value() || !sni_offset.has_value()) {
    return std::nullopt;
  }
  const auto computed = static_cast<std::int64_t>(*sni_offset) + *delta;
  if (computed <= 0) {
    return std::nullopt;
  }
  const auto offset = static_cast<std::size_t>(computed);
  if (offset >= payload_len) {
    return std::nullopt;
  }
  return offset;
}

}  // namespace

std::optional<std::size_t> resolve_position(std::string_view spec,
                                            std::optional<std::size_t> sni_offset,
                                            std::size_t payload_len) {
  const std::string_view text = str::trim(spec);
  if (text.empty()) {
    return std::nullopt;
  }

  if (text.rfind("abs:", 0) == 0) {
    const auto value = str::parse_u64(text.substr(4));
    if (!value.has_value() || *value == 0 || *value >= payload_len) {
      return std::nullopt;
    }
    return static_cast<std::size_t>(*value);
  }
  if (text == "sni" || text == "host") {
    return resolve_marker(text, text, sni_offset, payload_len);
  }
  if (text.rfind("sni", 0) == 0) {
    return resolve_marker(text, "sni", sni_offset, payload_len);
  }
  if (text.rfind("host", 0) == 0) {
    return resolve_marker(text, "host", sni_offset, payload_len);
  }
  return std::nullopt;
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

  std::vector<Piece> first;
  std::vector<Piece> second;
  chunk_range(0, split_offset, max_segment, first);
  chunk_range(split_offset, payload_len, max_segment, second);

  std::vector<Piece> ordered;
  ordered.reserve(first.size() + second.size());
  if (order == Order::forward) {
    ordered.insert(ordered.end(), first.begin(), first.end());
    ordered.insert(ordered.end(), second.begin(), second.end());
  } else {
    ordered.insert(ordered.end(), second.begin(), second.end());
    ordered.insert(ordered.end(), first.begin(), first.end());
  }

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

  constexpr std::uint16_t k_drop_mask =
      static_cast<std::uint16_t>(k_flag_fin | k_flag_syn | k_flag_rst | k_flag_urg);
  const unsigned kept_flags =
      static_cast<unsigned>(tcp->flags) & ~static_cast<unsigned>(k_drop_mask);
  const std::uint16_t flags =
      static_cast<std::uint16_t>(kept_flags | static_cast<unsigned>(k_flag_ack));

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

  const std::span<const std::uint8_t> payload = view.payload();
  Plan plan;
  plan.order = order;
  plan.split_offset = split_offset;
  plan.payload_len = payload_len;
  plan.emissions.reserve(ordered.size());

  std::size_t emitted_payload = 0;
  std::uint16_t ip_id = view.ip_id;
  for (const Piece& piece : ordered) {
    pkt::BuildSpec spec = base;
    spec.payload = payload.subspan(piece.offset, piece.length);
    spec.seq = tcp->seq + static_cast<std::uint32_t>(piece.offset);
    spec.ip_id = ip_id;
    ip_id = static_cast<std::uint16_t>(ip_id + 1);
    const auto packet = pkt::build_tcp(spec);
    if (!packet) {
      return std::unexpected(packet.error());
    }
    plan.emissions.push_back(Emission{*packet});
    emitted_payload += piece.length;
  }

  if (emitted_payload != payload_len) {
    return fail(Err::runtime, "split: emitted payload does not cover the original");
  }
  return plan;
}

}  // namespace kestrel::split
