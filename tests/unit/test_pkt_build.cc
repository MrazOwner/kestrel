#include <cstdint>
#include <vector>

#include "packets/pkt.h"
#include "packets/pkt_build.h"
#include "packets/pkt_tcp.h"
#include "test_framework.h"

namespace {

kestrel::pkt::BuildSpec base_spec() {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 1, 2, 3};
  spec.dst = {10, 9, 8, 7};
  spec.ttl = 64;
  spec.sport = 40000;
  spec.dport = 443;
  spec.seq = 0x01020304;
  spec.flags = 0x18;
  return spec;
}

}  // namespace

TEST(pkt_build_tcp_roundtrip) {
  auto spec = base_spec();
  const std::vector<std::uint8_t> payload = {1, 2, 3, 4, 5, 6, 7};
  spec.payload = payload;

  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  CHECK_EQ(packet->size(), 20u + 20u + payload.size());

  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK_EQ(view->payload_len, payload.size());

  const auto tcp = kestrel::pkt::tcp_parse(view->l4_bytes(), view->l3_len - view->l4_offset);
  CHECK(tcp.has_value());
  CHECK_EQ(tcp->src_port, 40000);
  CHECK_EQ(tcp->dst_port, 443);
  CHECK_EQ(tcp->seq, 0x01020304u);
  CHECK_EQ(tcp->window, 65535);
  CHECK(tcp->checksum != 0);
}

TEST(pkt_build_tcp_options_are_padded) {
  auto spec = base_spec();
  const std::vector<std::uint8_t> options = {2, 4, 0x05, 0xB4, 1, 1};  // MSS + 2 NOP
  spec.tcp_options = options;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  // Options are padded to a multiple of 4 bytes: 6 -> 8.
  CHECK_EQ(packet->size(), 20u + 28u);

  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  const auto tcp = kestrel::pkt::tcp_parse(view->l4_bytes(), view->l3_len - view->l4_offset);
  CHECK(tcp.has_value());
  CHECK_EQ(tcp->header_len, 28u);
  CHECK(tcp->has_mss);
}

TEST(pkt_build_ipv6_roundtrip) {
  auto spec = base_spec();
  spec.version = kestrel::pkt::IpVersion::v6;
  spec.src = {0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  spec.dst = {0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  CHECK_EQ(packet->size(), 40u + 20u);
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK(view->version == kestrel::pkt::IpVersion::v6);
  CHECK_EQ(view->ttl, 64);
}

TEST(pkt_build_udp_roundtrip) {
  auto spec = base_spec();
  const std::vector<std::uint8_t> payload = {0xde, 0xad, 0xbe, 0xef};
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_udp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK(view->l4 == kestrel::pkt::L4Proto::udp);
  CHECK_EQ(view->payload_len, payload.size());
}

TEST(pkt_build_rejects_oversized_options) {
  auto spec = base_spec();
  const std::vector<std::uint8_t> options(44, 0);
  spec.tcp_options = options;
  CHECK(!kestrel::pkt::build_tcp(spec).has_value());
}

TEST(pkt_build_rejects_oversized_payload) {
  auto spec = base_spec();
  const std::vector<std::uint8_t> payload(70000, 0);
  spec.payload = payload;
  CHECK(!kestrel::pkt::build_tcp(spec).has_value());
}

TEST(pkt_build_can_split_payload_into_two_segments) {
  auto spec = base_spec();
  const std::vector<std::uint8_t> payload = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
  spec.payload = payload;

  auto first_spec = spec;
  first_spec.payload = std::span<const std::uint8_t>(payload.data(), 4);
  auto second_spec = spec;
  second_spec.payload = std::span<const std::uint8_t>(payload.data() + 4, 6);
  second_spec.seq = spec.seq + 4;

  const auto first = kestrel::pkt::build_tcp(first_spec);
  const auto second = kestrel::pkt::build_tcp(second_spec);
  CHECK(first.has_value());
  CHECK(second.has_value());

  const auto first_view = kestrel::pkt::parse(*first);
  const auto second_view = kestrel::pkt::parse(*second);
  CHECK(first_view.has_value());
  CHECK(second_view.has_value());
  CHECK_EQ(first_view->payload_len, 4u);
  CHECK_EQ(second_view->payload_len, 6u);

  const auto first_tcp =
      kestrel::pkt::tcp_parse(first_view->l4_bytes(), first_view->l3_len - first_view->l4_offset);
  const auto second_tcp = kestrel::pkt::tcp_parse(second_view->l4_bytes(),
                                                  second_view->l3_len - second_view->l4_offset);
  CHECK(first_tcp.has_value());
  CHECK(second_tcp.has_value());
  CHECK_EQ(second_tcp->seq, first_tcp->seq + 4u);
  CHECK_EQ(first_view->payload()[3], 3);
  CHECK_EQ(second_view->payload()[0], 4);
}
