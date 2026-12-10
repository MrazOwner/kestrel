#include <cstdint>
#include <vector>

#include "engine/engine_watch.h"
#include "packets/pkt.h"
#include "packets/pkt_build.h"
#include "test_framework.h"

namespace {

kestrel::pkt::BuildSpec inbound_spec(std::uint16_t flags, std::size_t payload_size) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 2};
  spec.dst = {10, 0, 0, 1};
  spec.sport = 443;
  spec.dport = 50000;
  spec.seq = 9000;
  spec.ack = 1000;
  spec.flags = flags;
  (void)payload_size;
  return spec;
}

}  // namespace

TEST(watch_classifies_tcp_data_as_success_signal) {
  auto spec = inbound_spec(0x18, 0);
  const std::vector<std::uint8_t> payload = {1, 2, 3};
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK(kestrel::engine::Watch::classify(*view) == kestrel::engine::InboundSignal::data);
}

TEST(watch_classifies_rst_as_failure_signal) {
  auto spec = inbound_spec(0x04, 0);
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK(kestrel::engine::Watch::classify(*view) == kestrel::engine::InboundSignal::reset);
}

TEST(watch_ignores_plain_acks_and_non_tcp) {
  auto spec = inbound_spec(0x10, 0);
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK(kestrel::engine::Watch::classify(*view) == kestrel::engine::InboundSignal::ignore);

  kestrel::pkt::BuildSpec udp;
  udp.version = kestrel::pkt::IpVersion::v4;
  udp.src = {10, 0, 0, 2};
  udp.dst = {10, 0, 0, 1};
  udp.sport = 53;
  udp.dport = 50000;
  const auto udp_packet = kestrel::pkt::build_udp(udp);
  CHECK(udp_packet.has_value());
  const auto udp_view = kestrel::pkt::parse(*udp_packet);
  CHECK(udp_view.has_value());
  CHECK(kestrel::engine::Watch::classify(*udp_view) == kestrel::engine::InboundSignal::ignore);
}
