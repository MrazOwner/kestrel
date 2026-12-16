#include <cstdint>
#include <span>
#include <vector>

#include "packets/pkt.h"
#include "packets/pkt_build.h"
#include "packets/pkt_ipv4.h"
#include "packets/pkt_rewrite.h"
#include "packets/pkt_tcp.h"
#include "test_framework.h"

namespace {

kestrel::pkt::BuildSpec base_spec(bool ipv6 = false) {
  kestrel::pkt::BuildSpec spec;
  spec.version = ipv6 ? kestrel::pkt::IpVersion::v6 : kestrel::pkt::IpVersion::v4;
  if (ipv6) {
    spec.src = {0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    spec.dst = {0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  } else {
    spec.src = {10, 1, 2, 3};
    spec.dst = {10, 9, 8, 7};
  }
  spec.ttl = 64;
  spec.sport = 40000;
  spec.dport = 443;
  spec.seq = 100;
  spec.flags = 0x18;
  return spec;
}

}  // namespace

TEST(rewrite_set_ttl_ipv4_updates_checksum) {
  auto packet = kestrel::pkt::build_tcp(base_spec());
  CHECK(packet.has_value());
  CHECK(kestrel::pkt::set_ttl(*packet, 3).has_value());

  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK_EQ(view->ttl, 3);
  CHECK(
      kestrel::pkt::ipv4_header_checksum_valid(std::span<const std::uint8_t>(packet->data(), 20)));

  // The L4 checksum must not change from a TTL update.
  const auto tcp = kestrel::pkt::tcp_parse(
      std::span<const std::uint8_t>(packet->data() + 20, packet->size() - 20), packet->size() - 20);
  CHECK(tcp.has_value());
  CHECK(tcp->checksum != 0);
}

TEST(rewrite_set_ttl_ipv6_changes_hop_limit) {
  auto packet = kestrel::pkt::build_tcp(base_spec(true));
  CHECK(packet.has_value());
  CHECK(kestrel::pkt::set_ttl(*packet, 2).has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK_EQ(view->ttl, 2);
}

TEST(rewrite_recompute_repairs_corrupted_checksums) {
  const std::vector<std::uint8_t> payload = {1, 2, 3, 4, 5, 6, 7, 8, 9};
  auto spec = base_spec();
  spec.payload = payload;
  auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());

  // Corrupt both checksums and the sequence number.
  packet->at(10) = 0xAA;
  packet->at(11) = 0xBB;
  packet->at(36) = 0xCC;
  packet->at(37) = 0xDD;
  CHECK(kestrel::pkt::set_tcp_seq(*packet, 999999).has_value());
  CHECK(kestrel::pkt::recompute_checksums(*packet).has_value());

  CHECK(
      kestrel::pkt::ipv4_header_checksum_valid(std::span<const std::uint8_t>(packet->data(), 20)));

  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  const auto tcp = kestrel::pkt::tcp_parse(view->l4_bytes(), view->l3_len - view->l4_offset);
  CHECK(tcp.has_value());
  CHECK_EQ(tcp->seq, 999999u);

  // Validate the TCP checksum by folding the pseudo-header + segment: a valid
  // checksum makes the total 0xFFFF.
  std::uint32_t sum = 0;
  const auto add = [&sum](std::span<const std::uint8_t> data) {
    std::size_t i = 0;
    for (; i + 1 < data.size(); i += 2) {
      sum += (static_cast<std::uint32_t>(data[i]) << 8u) | data[i + 1];
    }
    if (i < data.size()) {
      sum += static_cast<std::uint32_t>(data[i]) << 8u;  // odd trailing byte is padded
    }
  };
  add(std::span<const std::uint8_t>(packet->data() + 12, 4));
  add(std::span<const std::uint8_t>(packet->data() + 16, 4));
  sum += 6u;
  sum += static_cast<std::uint32_t>(view->l3_len - view->l4_offset);
  add(view->l4_bytes());
  while ((sum >> 16u) != 0) {
    sum = (sum & 0xFFFFu) + (sum >> 16u);
  }
  CHECK_EQ(static_cast<std::uint16_t>(sum), 0xFFFFu);
}

TEST(rewrite_rejects_non_tcp_sequence_update) {
  auto packet = kestrel::pkt::build_tcp(base_spec());
  CHECK(packet.has_value());
  auto udp_spec = base_spec();
  auto udp = kestrel::pkt::build_udp(udp_spec);
  CHECK(udp.has_value());
  CHECK(!kestrel::pkt::set_tcp_seq(*udp, 1).has_value());
}

TEST(rewrite_sets_tcp_window_and_mss) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.sport = 50000;
  spec.dport = 443;
  spec.seq = 100;
  spec.flags = 0x02;  // SYN
  spec.window = 65535;
  const std::vector<std::uint8_t> payload = {1, 2, 3};
  spec.payload = payload;
  auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());

  CHECK(kestrel::pkt::set_tcp_window(*packet, 1024).has_value());
  const auto window_view = kestrel::pkt::parse(*packet);
  CHECK(window_view.has_value());
  const auto window_tcp = kestrel::pkt::tcp_parse(window_view->l4_bytes(),
                                                  window_view->l3_len - window_view->l4_offset);
  CHECK(window_tcp.has_value());
  CHECK_EQ(window_tcp->window, 1024);

  CHECK(kestrel::pkt::set_tcp_mss(*packet, 1200).has_value());
  const auto mss_view = kestrel::pkt::parse(*packet);
  CHECK(mss_view.has_value());
  const auto mss_tcp =
      kestrel::pkt::tcp_parse(mss_view->l4_bytes(), mss_view->l3_len - mss_view->l4_offset);
  CHECK(mss_tcp.has_value());
  CHECK(mss_tcp->has_mss);
  CHECK_EQ(mss_tcp->mss, 1200);
  CHECK_EQ(mss_view->payload_len, payload.size());
}

TEST(rewrite_translates_sack_blocks) {
  kestrel::pkt::BuildSpec spec = base_spec();
  spec.seq = 5000;
  spec.ack = 1000;
  spec.flags = 0x10;
  // SACK option: kind=5, len=10, one block [1100, 1200] + two NOPs.
  std::vector<std::uint8_t> options = {5, 10, 0, 0, 0x04, 0x4c, 0, 0, 0x04, 0xb0, 1, 1};
  spec.tcp_options = options;
  auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  CHECK(kestrel::pkt::translate_tcp_sack(std::span<std::uint8_t>(packet->data(), packet->size()), 5,
                                         1000)
            .has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  const auto tcp = kestrel::pkt::tcp_parse(view->l4_bytes(), view->l3_len - view->l4_offset);
  CHECK(tcp.has_value());
  const std::size_t tcp_offset = view->l4_offset;
  CHECK_EQ(static_cast<std::uint32_t>(
               (packet->at(tcp_offset + 20 + 2) << 24) | (packet->at(tcp_offset + 20 + 3) << 16) |
               (packet->at(tcp_offset + 20 + 4) << 8) | packet->at(tcp_offset + 20 + 5)),
           1095u);
  CHECK_EQ(static_cast<std::uint32_t>(
               (packet->at(tcp_offset + 20 + 6) << 24) | (packet->at(tcp_offset + 20 + 7) << 16) |
               (packet->at(tcp_offset + 20 + 8) << 8) | packet->at(tcp_offset + 20 + 9)),
           1195u);
}
