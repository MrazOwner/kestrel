#include <cstdint>
#include <string>
#include <vector>

#include "packets/pkt.h"
#include "packets/pkt_build.h"
#include "packets/pkt_flow.h"
#include "test_framework.h"

namespace {

kestrel::pkt::BuildSpec spec_for(bool ipv6, std::uint16_t sport, std::uint16_t dport) {
  kestrel::pkt::BuildSpec spec;
  spec.version = ipv6 ? kestrel::pkt::IpVersion::v6 : kestrel::pkt::IpVersion::v4;
  if (ipv6) {
    spec.src = {0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    spec.dst = {0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  } else {
    spec.src = {192, 168, 0, 2};
    spec.dst = {1, 1, 1, 1};
  }
  spec.sport = sport;
  spec.dport = dport;
  spec.flags = 0x02;
  return spec;
}

}  // namespace

TEST(flow_key_from_ipv4_packet) {
  const auto packet = kestrel::pkt::build_tcp(spec_for(false, 51000, 443));
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  const auto key = kestrel::pkt::flow_key(*view);
  CHECK(key.has_value());
  CHECK(key->version == kestrel::pkt::IpVersion::v4);
  CHECK_EQ(key->sport, 51000);
  CHECK_EQ(key->dport, 443);
  CHECK_EQ(key->protocol, 6);
  CHECK_EQ(key->src[0], 192);
  CHECK_EQ(key->dst[3], 1);
}

TEST(flow_key_reverse_swaps_endpoints) {
  const auto packet = kestrel::pkt::build_tcp(spec_for(false, 51000, 443));
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  const auto key = kestrel::pkt::flow_key(*view);
  CHECK(key.has_value());

  const auto reverse = kestrel::pkt::reversed(*key);
  CHECK_EQ(reverse.sport, 443);
  CHECK_EQ(reverse.dport, 51000);
  CHECK(reverse != *key);
  CHECK(kestrel::pkt::reversed(reverse) == *key);
  CHECK(kestrel::pkt::flow_hash(reverse) != kestrel::pkt::flow_hash(*key));
}

TEST(flow_text_is_human_readable) {
  const auto packet = kestrel::pkt::build_tcp(spec_for(false, 51000, 443));
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  const auto key = kestrel::pkt::flow_key(*view);
  CHECK(key.has_value());
  const std::string text = kestrel::pkt::flow_text(*key);
  CHECK(text.find("192.168.0.2:51000 -> 1.1.1.1:443 tcp") != std::string::npos);
}

TEST(flow_key_ipv6) {
  const auto packet = kestrel::pkt::build_tcp(spec_for(true, 51000, 443));
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  const auto key = kestrel::pkt::flow_key(*view);
  CHECK(key.has_value());
  CHECK(key->version == kestrel::pkt::IpVersion::v6);
  CHECK_EQ(key->src[0], 0x20);
  CHECK_EQ(key->src[1], 0x01);
  const std::string text = kestrel::pkt::flow_text(*key);
  CHECK(text.find("2001:") != std::string::npos);
  CHECK(text.find(" tcp") != std::string::npos);
}

TEST(flow_hash_differs_for_ports) {
  const auto first = kestrel::pkt::build_tcp(spec_for(false, 51000, 443));
  const auto second = kestrel::pkt::build_tcp(spec_for(false, 51001, 443));
  CHECK(first.has_value());
  CHECK(second.has_value());
  const auto first_view = kestrel::pkt::parse(*first);
  const auto second_view = kestrel::pkt::parse(*second);
  CHECK(first_view.has_value());
  CHECK(second_view.has_value());
  const auto first_key = kestrel::pkt::flow_key(*first_view);
  const auto second_key = kestrel::pkt::flow_key(*second_view);
  CHECK(first_key.has_value());
  CHECK(second_key.has_value());
  CHECK(kestrel::pkt::flow_hash(*first_key) != kestrel::pkt::flow_hash(*second_key));
}
