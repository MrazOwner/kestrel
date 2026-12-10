#include <cstdint>
#include <span>
#include <vector>

#include "packets/pkt.h"
#include "packets/pkt_build.h"
#include "packets/pkt_ipv4.h"
#include "packets/pkt_tcp.h"
#include "packets/pkt_udp.h"
#include "test_framework.h"
#include "util/bytes.h"

namespace {

kestrel::pkt::BuildSpec tcp_spec() {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.ttl = 64;
  spec.ip_id = 7;
  spec.sport = 51234;
  spec.dport = 443;
  spec.seq = 305419896;
  spec.ack = 0;
  spec.flags = 0x02;
  return spec;
}

std::vector<std::uint8_t> payload_bytes(std::size_t size) {
  std::vector<std::uint8_t> payload(size);
  for (std::size_t i = 0; i < size; ++i) {
    payload[i] = static_cast<std::uint8_t>(i + 1);
  }
  return payload;
}

}  // namespace

TEST(pkt_parse_ipv4_tcp_syn) {
  const auto packet = kestrel::pkt::build_tcp(tcp_spec());
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK(view->version == kestrel::pkt::IpVersion::v4);
  CHECK(view->l4 == kestrel::pkt::L4Proto::tcp);
  CHECK_EQ(view->ttl, 64);
  CHECK_EQ(view->l3_len, packet->size());
  CHECK_EQ(view->l4_offset, 20u);
  CHECK_EQ(view->payload_len, 0u);
  CHECK(!view->fragmented);
  CHECK(
      kestrel::pkt::ipv4_header_checksum_valid(std::span<const std::uint8_t>(packet->data(), 20)));
}

TEST(pkt_parse_ipv4_tcp_with_options_and_payload) {
  auto spec = tcp_spec();
  const auto payload = payload_bytes(120);
  const std::vector<std::uint8_t> options = {2, 4, 0x05, 0xB4};  // MSS 1460
  spec.payload = payload;
  spec.tcp_options = options;
  spec.flags = 0x18;
  spec.ack = 42;

  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK_EQ(view->payload_len, 120u);
  CHECK_EQ(view->payload_offset, 20u + 24u);

  const auto tcp = kestrel::pkt::tcp_parse(
      std::span<const std::uint8_t>(packet->data() + 20, packet->size() - 20), 144);
  CHECK(tcp.has_value());
  CHECK_EQ(tcp->src_port, 51234);
  CHECK_EQ(tcp->dst_port, 443);
  CHECK_EQ(tcp->header_len, 24u);
  CHECK(tcp->has_mss);
  CHECK_EQ(tcp->mss, 1460);
  CHECK(kestrel::pkt::has_flag(tcp->flags, kestrel::pkt::TcpFlag::psh));
  CHECK(kestrel::pkt::has_flag(tcp->flags, kestrel::pkt::TcpFlag::ack));
  CHECK(!kestrel::pkt::has_flag(tcp->flags, kestrel::pkt::TcpFlag::rst));
  CHECK(view->payload().size() == payload.size());
}

TEST(pkt_parse_ipv6_tcp) {
  auto spec = tcp_spec();
  spec.version = kestrel::pkt::IpVersion::v6;
  spec.src = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  spec.dst = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  spec.ttl = 63;
  const auto payload = payload_bytes(10);
  spec.payload = payload;

  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK(view->version == kestrel::pkt::IpVersion::v6);
  CHECK(view->l4 == kestrel::pkt::L4Proto::tcp);
  CHECK_EQ(view->ttl, 63);
  CHECK_EQ(view->l4_offset, 40u);
  CHECK_EQ(view->payload_len, 10u);
}

TEST(pkt_parse_ipv4_udp) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {192, 168, 1, 10};
  spec.dst = {8, 8, 8, 8};
  spec.ttl = 64;
  spec.sport = 53000;
  spec.dport = 53;
  const std::vector<std::uint8_t> payload = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
  spec.payload = payload;

  const auto packet = kestrel::pkt::build_udp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK(view->l4 == kestrel::pkt::L4Proto::udp);
  CHECK_EQ(view->payload_len, payload.size());
  const auto udp = kestrel::pkt::udp_parse(
      std::span<const std::uint8_t>(packet->data() + 20, packet->size() - 20), packet->size() - 20);
  CHECK(udp.has_value());
  CHECK_EQ(udp->src_port, 53000);
  CHECK_EQ(udp->dst_port, 53);
  CHECK(udp->checksum != 0);
}

TEST(pkt_parse_rejects_malformed_packets) {
  CHECK(!kestrel::pkt::parse({}).has_value());
  const std::vector<std::uint8_t> short_packet(10, 0x45);
  CHECK(!kestrel::pkt::parse(short_packet).has_value());

  auto spec = tcp_spec();
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());

  // Truncated buffer.
  CHECK(!kestrel::pkt::parse(std::span<const std::uint8_t>(packet->data(), 19)).has_value());

  // Total length beyond the buffer.
  auto corrupt = *packet;
  kestrel::bytes::store_be16(corrupt.data() + 2, 1000);
  CHECK(!kestrel::pkt::parse(corrupt).has_value());

  // Unsupported version.
  auto bad_version = *packet;
  bad_version[0] = 0x75;
  CHECK(!kestrel::pkt::parse(bad_version).has_value());
}

TEST(pkt_parse_marks_non_first_fragment) {
  const auto packet = kestrel::pkt::build_tcp(tcp_spec());
  CHECK(packet.has_value());
  auto fragment = *packet;
  kestrel::bytes::store_be16(fragment.data() + 6, 0x0010);  // fragment offset 2 * 8 bytes
  const auto view = kestrel::pkt::parse(fragment);
  CHECK(view.has_value());
  CHECK(view->fragmented);
  CHECK(!view->has_l4());
}
