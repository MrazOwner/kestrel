#include <cstdint>
#include <span>
#include <vector>

#include "engine/engine_shield.h"
#include "packets/pkt.h"
#include "packets/pkt_build.h"
#include "packets/pkt_tcp.h"
#include "test_framework.h"
#include "util/bytes.h"
#include "util/checksum.h"

namespace {

constexpr std::uint32_t k_client_seq = 1000;
constexpr std::size_t k_fake_len = 50;

kestrel::pkt::BuildSpec client_spec(std::uint32_t seq, std::uint16_t sport) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.ttl = 64;
  spec.sport = sport;
  spec.dport = 443;
  spec.seq = seq;
  spec.ack = 500;
  spec.flags = 0x18;
  return spec;
}

kestrel::pkt::BuildSpec server_spec(std::uint16_t dport) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 2};
  spec.dst = {10, 0, 0, 1};
  spec.ttl = 64;
  spec.sport = 443;
  spec.dport = dport;
  spec.seq = 7000;
  spec.ack = 0;
  spec.flags = 0x10;
  return spec;
}

kestrel::engine::Shield::Expectation expectation_for(std::uint16_t sport) {
  kestrel::engine::Shield::Expectation expectation;
  expectation.key.version = kestrel::pkt::IpVersion::v4;
  expectation.key.src = {10, 0, 0, 1};
  expectation.key.dst = {10, 0, 0, 2};
  expectation.key.sport = sport;
  expectation.key.dport = 443;
  expectation.key.protocol = 6;
  expectation.seq = k_client_seq;
  expectation.length = k_fake_len;
  expectation.expires_ms = 2000;
  return expectation;
}

std::vector<std::uint8_t> build_icmp_unreachable(std::uint16_t sport) {
  const auto client = kestrel::pkt::build_tcp(client_spec(k_client_seq, sport));
  CHECK(client.has_value());
  // Quote the first 28 bytes (IP header + TCP ports/seq).
  std::vector<std::uint8_t> quoted(client->begin(), client->begin() + 28);

  std::vector<std::uint8_t> packet(20 + 8 + quoted.size(), 0);
  packet[0] = 0x45;
  const std::uint16_t total = static_cast<std::uint16_t>(packet.size());
  kestrel::bytes::store_be16(packet.data() + 2, total);
  packet[8] = 64;
  packet[9] = 1;                                      // ICMP
  kestrel::bytes::store_be16(packet.data() + 12, 0);  // 10.0.0.2
  packet[12] = 10;
  packet[13] = 0;
  packet[14] = 0;
  packet[15] = 2;
  kestrel::bytes::store_be16(packet.data() + 16, 0);
  packet[16] = 10;
  packet[17] = 0;
  packet[18] = 0;
  packet[19] = 1;
  kestrel::bytes::store_be16(
      packet.data() + 10,
      kestrel::checksum::internet_checksum(std::span<const std::uint8_t>(packet.data(), 20)));
  // ICMP: destination unreachable, fragmentation needed.
  packet[20] = 3;
  packet[21] = 4;
  // ICMP checksum over header + quoted bytes.
  std::span<std::uint8_t> icmp(packet.data() + 20, 8 + quoted.size());
  kestrel::bytes::store_be16(icmp.data() + 2, 0);
  kestrel::bytes::store_be16(icmp.data() + 2, kestrel::checksum::internet_checksum(icmp));
  std::copy(quoted.begin(), quoted.end(), packet.begin() + 28);
  return packet;
}

}  // namespace

TEST(shield_drops_rst_for_armed_flow) {
  kestrel::engine::Shield shield;
  shield.arm(expectation_for(50000).key, k_client_seq, k_fake_len, 1000);

  kestrel::pkt::BuildSpec rst = server_spec(50000);
  rst.flags = 0x04;  // RST
  const auto packet = kestrel::pkt::build_tcp(rst);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  CHECK(shield.should_drop(*view, 1200));
  CHECK(shield.should_drop(*view, 2900));
  CHECK(!shield.should_drop(*view, 3500));  // expectation expired

  // A RST for a different flow is not touched.
  kestrel::pkt::BuildSpec other = server_spec(50001);
  other.flags = 0x04;
  const auto other_packet = kestrel::pkt::build_tcp(other);
  CHECK(other_packet.has_value());
  const auto other_view = kestrel::pkt::parse(*other_packet);
  CHECK(other_view.has_value());
  CHECK(!shield.should_drop(*other_view, 1200));
}

TEST(shield_does_not_drop_non_rst_packets) {
  kestrel::engine::Shield shield;
  shield.arm(expectation_for(50000).key, k_client_seq, k_fake_len, 1000);

  auto ack = server_spec(50000);
  ack.flags = 0x10;
  const auto packet = kestrel::pkt::build_tcp(ack);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK(!shield.should_drop(*view, 1200));
}

TEST(shield_drops_icmp_quoting_our_fake) {
  kestrel::engine::Shield shield;
  shield.arm(expectation_for(50000).key, k_client_seq, k_fake_len, 1000);

  const std::vector<std::uint8_t> icmp = build_icmp_unreachable(50000);
  const auto view = kestrel::pkt::parse(icmp);
  CHECK(view.has_value());
  CHECK_EQ(view->protocol, 1);
  CHECK(shield.should_drop(*view, 1200));

  const std::vector<std::uint8_t> unrelated = build_icmp_unreachable(50001);
  const auto unrelated_view = kestrel::pkt::parse(unrelated);
  CHECK(unrelated_view.has_value());
  CHECK(!shield.should_drop(*unrelated_view, 1200));
}

TEST(shield_detects_fake_leak_via_ack) {
  kestrel::engine::Shield shield;
  shield.arm(expectation_for(50000).key, k_client_seq, k_fake_len, 1000);

  auto ack = server_spec(50000);
  ack.flags = 0x10;
  ack.ack = k_client_seq + static_cast<std::uint32_t>(k_fake_len);  // covers the whole fake
  const auto leaked = kestrel::pkt::build_tcp(ack);
  CHECK(leaked.has_value());
  const auto leaked_view = kestrel::pkt::parse(*leaked);
  CHECK(leaked_view.has_value());
  CHECK(shield.leak_detected(*leaked_view));

  ack.ack = k_client_seq + 10;  // covers only part of the fake
  const auto partial = kestrel::pkt::build_tcp(ack);
  CHECK(partial.has_value());
  const auto partial_view = kestrel::pkt::parse(*partial);
  CHECK(partial_view.has_value());
  CHECK(!shield.leak_detected(*partial_view));
}

TEST(shield_expire_cleans_entries) {
  kestrel::engine::Shield shield;
  shield.arm(expectation_for(50000).key, k_client_seq, k_fake_len, 1000, 500);
  CHECK_EQ(shield.size(), 1u);
  shield.expire(1400);
  CHECK_EQ(shield.size(), 1u);
  shield.expire(1600);
  CHECK_EQ(shield.size(), 0u);
}
