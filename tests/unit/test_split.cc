#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "packets/pkt.h"
#include "packets/pkt_build.h"
#include "packets/pkt_tcp.h"
#include "split/split.h"
#include "test_framework.h"
#include "util/bytes.h"
#include "util/checksum.h"

namespace {

kestrel::pkt::BuildSpec tcp_spec(std::size_t payload_size) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.ttl = 47;
  spec.ip_id = 1234;
  spec.sport = 50000;
  spec.dport = 443;
  spec.seq = 0x10000000;
  spec.ack = 0x20000000;
  spec.flags = 0x18;
  spec.window = 4096;
  (void)payload_size;
  return spec;
}

struct Parsed {
  std::vector<std::uint8_t> payload;
  std::uint32_t seq{0};
  std::uint16_t sport{0};
  std::uint16_t dport{0};
  std::uint8_t ttl{0};
};

std::optional<Parsed> parse_emission(const std::vector<std::uint8_t>& bytes) {
  const auto view = kestrel::pkt::parse(bytes);
  if (!view || view->l4 != kestrel::pkt::L4Proto::tcp) {
    return std::nullopt;
  }
  const auto tcp = kestrel::pkt::tcp_parse(view->l4_bytes(), view->l3_len - view->l4_offset);
  if (!tcp) {
    return std::nullopt;
  }
  Parsed parsed;
  parsed.payload.assign(view->payload().begin(), view->payload().end());
  parsed.seq = tcp->seq;
  parsed.sport = tcp->src_port;
  parsed.dport = tcp->dst_port;
  parsed.ttl = view->ttl;
  return parsed;
}

// Independent TCP checksum over the emission bytes (IPv4 pseudo-header).
bool tcp_checksum_valid(const std::vector<std::uint8_t>& bytes) {
  const auto view = kestrel::pkt::parse(bytes);
  if (!view || view->version != kestrel::pkt::IpVersion::v4) {
    return false;
  }
  const auto tcp = kestrel::pkt::tcp_parse(view->l4_bytes(), view->l3_len - view->l4_offset);
  if (!tcp) {
    return false;
  }
  std::vector<std::uint8_t> pseudo(bytes.begin() + 12, bytes.begin() + 20);
  pseudo.push_back(0);
  pseudo.push_back(6);
  const auto l4_len = static_cast<std::uint16_t>(view->l3_len - view->l4_offset);
  pseudo.push_back(static_cast<std::uint8_t>(l4_len >> 8u));
  pseudo.push_back(static_cast<std::uint8_t>(l4_len & 0xFFu));
  std::vector<std::uint8_t> segment(bytes.begin() + static_cast<std::ptrdiff_t>(view->l4_offset),
                                    bytes.begin() + static_cast<std::ptrdiff_t>(view->l3_len));
  segment[16] = 0;
  segment[17] = 0;
  pseudo.insert(pseudo.end(), segment.begin(), segment.end());
  return kestrel::checksum::internet_checksum(pseudo) == tcp->checksum;
}

std::vector<std::uint8_t> pattern(std::size_t size) {
  std::vector<std::uint8_t> data(size);
  for (std::size_t i = 0; i < size; ++i) {
    data[i] = static_cast<std::uint8_t>((i * 31u + 7u) & 0xFFu);
  }
  return data;
}

}  // namespace

TEST(split_resolve_position_variants) {
  using kestrel::split::resolve_position;
  const std::optional<std::size_t> sni = 120;
  CHECK_EQ(resolve_position("abs:40", sni, 300).value_or(0), 40u);
  CHECK_EQ(resolve_position("sni", sni, 300).value_or(0), 120u);
  CHECK_EQ(resolve_position("host", sni, 300).value_or(0), 120u);
  CHECK_EQ(resolve_position("sni+5", sni, 300).value_or(0), 125u);
  CHECK_EQ(resolve_position("host-20", sni, 300).value_or(0), 100u);

  CHECK(!resolve_position("sni+5", std::nullopt, 300).has_value());
  CHECK(!resolve_position("abs:0", sni, 300).has_value());
  CHECK(!resolve_position("abs:300", sni, 300).has_value());
  CHECK(!resolve_position("abs:999", sni, 300).has_value());
  CHECK(!resolve_position("bogus", sni, 300).has_value());
  CHECK(!resolve_position("", sni, 300).has_value());
  CHECK(!resolve_position("sni-500", sni, 300).has_value());
}

TEST(split_plan_covers_original_payload_in_order) {
  auto spec = tcp_spec(100);
  const auto payload = pattern(100);
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  const auto plan = kestrel::split::plan_tcp_split(*view, 40, kestrel::split::Order::forward);
  CHECK(plan.has_value());
  CHECK_EQ(plan->emissions.size(), 2u);

  std::vector<std::uint8_t> reassembled;
  for (const auto& emission : plan->emissions) {
    const auto parsed = parse_emission(emission.bytes);
    CHECK(parsed.has_value());
    CHECK(tcp_checksum_valid(emission.bytes));
    CHECK_EQ(parsed->sport, 50000);
    CHECK_EQ(parsed->dport, 443);
    CHECK_EQ(parsed->ttl, 47);
    reassembled.insert(reassembled.end(), parsed->payload.begin(), parsed->payload.end());
  }
  CHECK(reassembled == payload);

  const auto first = parse_emission(plan->emissions[0].bytes);
  const auto second = parse_emission(plan->emissions[1].bytes);
  CHECK(first.has_value());
  CHECK(second.has_value());
  CHECK_EQ(first->seq, 0x10000000u);
  CHECK_EQ(second->seq, 0x10000000u + 40u);
  CHECK_EQ(first->payload.size(), 40u);
  CHECK_EQ(second->payload.size(), 60u);
}

TEST(split_plan_disorder_sends_second_part_first) {
  auto spec = tcp_spec(100);
  const auto payload = pattern(100);
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  const auto plan = kestrel::split::plan_tcp_split(*view, 30, kestrel::split::Order::disorder);
  CHECK(plan.has_value());
  CHECK_EQ(plan->emissions.size(), 2u);

  const auto first = parse_emission(plan->emissions[0].bytes);
  const auto second = parse_emission(plan->emissions[1].bytes);
  CHECK(first.has_value());
  CHECK(second.has_value());
  CHECK_EQ(first->seq, 0x10000000u + 30u);  // tail goes first
  CHECK_EQ(second->seq, 0x10000000u);       // head goes second
  CHECK_EQ(first->payload.size(), 70u);
  CHECK_EQ(second->payload.size(), 30u);
}

TEST(split_plan_chunks_large_payload) {
  auto spec = tcp_spec(3000);
  const auto payload = pattern(3000);
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  const auto plan =
      kestrel::split::plan_tcp_split(*view, 1000, kestrel::split::Order::forward, 1400);
  CHECK(plan.has_value());
  // [0,1000) -> 1 chunk; [1000,3000) -> 2 chunks
  CHECK_EQ(plan->emissions.size(), 3u);

  std::uint32_t expected_seq = 0x10000000u;
  std::vector<std::uint8_t> reassembled;
  for (const auto& emission : plan->emissions) {
    const auto parsed = parse_emission(emission.bytes);
    CHECK(parsed.has_value());
    CHECK(tcp_checksum_valid(emission.bytes));
    CHECK_EQ(parsed->seq, expected_seq);
    CHECK(parsed->payload.size() <= 1400u);
    expected_seq += static_cast<std::uint32_t>(parsed->payload.size());
    reassembled.insert(reassembled.end(), parsed->payload.begin(), parsed->payload.end());
  }
  CHECK(reassembled == payload);
  CHECK_EQ(expected_seq, 0x10000000u + 3000u);
}

TEST(split_plan_rejects_bad_offsets) {
  auto spec = tcp_spec(10);
  const std::vector<std::uint8_t> payload = pattern(10);
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  CHECK(!kestrel::split::plan_tcp_split(*view, 0, kestrel::split::Order::forward).has_value());
  CHECK(!kestrel::split::plan_tcp_split(*view, 10, kestrel::split::Order::forward).has_value());
  CHECK(!kestrel::split::plan_tcp_split(*view, 99, kestrel::split::Order::forward).has_value());
}

TEST(split_plan_preserves_ipv6_addresses) {
  auto spec = tcp_spec(50);
  spec.version = kestrel::pkt::IpVersion::v6;
  spec.src = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  spec.dst = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  const auto payload = pattern(50);
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  const auto plan = kestrel::split::plan_tcp_split(*view, 20, kestrel::split::Order::forward);
  CHECK(plan.has_value());
  for (const auto& emission : plan->emissions) {
    const auto parsed = kestrel::pkt::parse(emission.bytes);
    CHECK(parsed.has_value());
    CHECK(parsed->version == kestrel::pkt::IpVersion::v6);
    CHECK_EQ(parsed->payload_len, emission.bytes.size() - 40u - 20u);
  }
}

TEST(split_ip_fragments_cover_the_original_packet) {
  auto spec = tcp_spec(100);
  const std::vector<std::uint8_t> payload = pattern(100);
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  const auto plan = kestrel::split::plan_ip_fragments(*view, 32, kestrel::split::Order::forward);
  CHECK(plan.has_value());
  CHECK_EQ(plan->emissions.size(), 2u);

  // First fragment: MF set, offset 0. Second: offset = first length / 8.
  const auto first = kestrel::pkt::parse(plan->emissions[0].bytes);
  const auto second = kestrel::pkt::parse(plan->emissions[1].bytes);
  CHECK(first.has_value());
  CHECK(second.has_value());
  CHECK(first->fragmented);
  CHECK(second->fragmented);
  CHECK_EQ(first->l3_len, plan->emissions[0].bytes.size());
  CHECK_EQ(second->l3_len, plan->emissions[1].bytes.size());

  // Concatenating the fragment IP payloads restores the original IP payload.
  std::vector<std::uint8_t> reassembled;
  reassembled.insert(reassembled.end(), plan->emissions[0].bytes.begin() + 20,
                     plan->emissions[0].bytes.end());
  reassembled.insert(reassembled.end(), plan->emissions[1].bytes.begin() + 20,
                     plan->emissions[1].bytes.end());
  const std::vector<std::uint8_t> original_payload(packet->begin() + 20, packet->end());
  CHECK(reassembled == original_payload);
}

TEST(split_ip_fragments_disorder_reverses_order) {
  auto spec = tcp_spec(60);
  const std::vector<std::uint8_t> payload = pattern(60);
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  const auto forward = kestrel::split::plan_ip_fragments(*view, 24, kestrel::split::Order::forward);
  const auto disorder =
      kestrel::split::plan_ip_fragments(*view, 24, kestrel::split::Order::disorder);
  CHECK(forward.has_value());
  CHECK(disorder.has_value());
  CHECK_EQ(forward->emissions.size(), 2u);
  CHECK_EQ(disorder->emissions.size(), 2u);
  CHECK(forward->emissions[0].bytes == disorder->emissions[1].bytes);
  CHECK(forward->emissions[1].bytes == disorder->emissions[0].bytes);
}

TEST(split_ip_fragments_covers_ipv6_payload) {
  auto spec = tcp_spec(64);
  spec.version = kestrel::pkt::IpVersion::v6;
  spec.src = {0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  spec.dst = {0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  const std::vector<std::uint8_t> payload = pattern(64);
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK(view->version == kestrel::pkt::IpVersion::v6);

  const auto plan = kestrel::split::plan_ip_fragments(*view, 32, kestrel::split::Order::forward);
  CHECK(plan.has_value());
  CHECK_EQ(plan->emissions.size(), 2u);

  const auto& first = plan->emissions[0].bytes;
  const auto& second = plan->emissions[1].bytes;
  // Fixed IPv6 header, then a Fragment header.
  CHECK_EQ(static_cast<unsigned>(first[0] >> 4u), 6u);
  CHECK_EQ(first[6], 44);  // next header: fragment
  CHECK_EQ(second[6], 44);
  CHECK_EQ(first[40], 6);  // fragment next header: TCP
  CHECK_EQ(kestrel::bytes::load_be16(first.data() + 4), static_cast<std::uint16_t>(8 + 32));
  const std::uint16_t first_flags = kestrel::bytes::load_be16(first.data() + 42);
  const std::uint16_t second_flags = kestrel::bytes::load_be16(second.data() + 42);
  CHECK_EQ(static_cast<unsigned>(first_flags & 0x0001u), 1u);   // more fragments
  CHECK_EQ(static_cast<unsigned>(second_flags & 0x0001u), 0u);  // last fragment
  CHECK_EQ(static_cast<unsigned>(second_flags >> 3u), 4u);      // offset in 8-byte units
  // Both fragments share the identification.
  CHECK(kestrel::bytes::load_be32(first.data() + 44) ==
        kestrel::bytes::load_be32(second.data() + 44));

  // Concatenating the fragmentable parts restores the original IPv6 payload.
  std::vector<std::uint8_t> reassembled(plan->emissions[0].bytes.begin() + 48,
                                        plan->emissions[0].bytes.end());
  reassembled.insert(reassembled.end(), plan->emissions[1].bytes.begin() + 48,
                     plan->emissions[1].bytes.end());
  const std::vector<std::uint8_t> original_payload(packet->begin() + 40, packet->end());
  CHECK(reassembled == original_payload);
}

TEST(split_ip_fragments_disorder_reverses_ipv6_order) {
  auto spec = tcp_spec(40);
  spec.version = kestrel::pkt::IpVersion::v6;
  spec.src = {0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  spec.dst = {0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  const std::vector<std::uint8_t> payload = pattern(40);
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  const auto forward = kestrel::split::plan_ip_fragments(*view, 16, kestrel::split::Order::forward);
  const auto disorder =
      kestrel::split::plan_ip_fragments(*view, 16, kestrel::split::Order::disorder);
  CHECK(forward.has_value());
  CHECK(disorder.has_value());
  CHECK(forward->emissions[0].bytes == disorder->emissions[1].bytes);
  CHECK(forward->emissions[1].bytes == disorder->emissions[0].bytes);
}

TEST(split_segments_preserve_tcp_options) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.sport = 50000;
  spec.dport = 443;
  spec.seq = 1000;
  spec.ack = 1;
  spec.flags = 0x18;
  // Timestamp option (kind 8, len 10): servers that negotiated timestamps
  // expect it on every segment, including our replacements.
  const std::array<std::uint8_t, 12> options = {8, 10, 0, 0, 0, 2, 0, 0, 0, 3, 1, 1};
  spec.tcp_options = options;
  const std::vector<std::uint8_t> payload = pattern(120);
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  const auto plan = kestrel::split::plan_tcp_split(*view, 60, kestrel::split::Order::forward);
  CHECK(plan.has_value());
  CHECK_EQ(plan->emissions.size(), 2u);
  for (const kestrel::split::Emission& emission : plan->emissions) {
    const auto segment = kestrel::pkt::parse(emission.bytes);
    CHECK(segment.has_value());
    const auto tcp =
        kestrel::pkt::tcp_parse(segment->l4_bytes(), segment->l3_len - segment->l4_offset);
    CHECK(tcp.has_value());
    CHECK(tcp->has_timestamps);
    CHECK_EQ(tcp->tsval, 2u);
  }
}

TEST(split_resolves_sld_endhost_markers) {
  using kestrel::split::resolve_position;
  constexpr std::size_t sni = 100;
  const std::string_view www = "www.youtube.com";
  CHECK_EQ(resolve_position("sld", sni, 800, www.size(), www).value_or(0), 104u);
  CHECK_EQ(resolve_position("sld+3", sni, 800, www.size(), www).value_or(0), 107u);
  CHECK_EQ(resolve_position("midsld", sni, 800, www.size(), www).value_or(0), 107u);
  CHECK_EQ(resolve_position("midsld-1", sni, 800, www.size(), www).value_or(0), 106u);
  CHECK_EQ(resolve_position("endhost", sni, 800, www.size(), www).value_or(0), 115u);
  CHECK_EQ(resolve_position("endhost-1", sni, 800, www.size(), www).value_or(0), 114u);

  // Multi-part public suffix: the SLD is "example", not "co".
  const std::string_view uk = "a.example.co.uk";
  CHECK_EQ(resolve_position("sld", sni, 800, uk.size(), uk).value_or(0), 102u);
  CHECK_EQ(resolve_position("midsld", sni, 800, uk.size(), uk).value_or(0), 105u);

  // Single-label host: the label itself is the SLD.
  CHECK_EQ(resolve_position("sld", sni, 800, 9, "localhost").value_or(0), 100u);

  // Host-dependent markers cannot resolve without a hostname.
  CHECK(!resolve_position("sld", sni, 800, 0, {}).has_value());
  CHECK(!resolve_position("midsld", sni, 800, 0, {}).has_value());
}
