#include <array>
#include <chrono>
#include <cstdint>
#include <thread>
#include <vector>

#include "configs/cfg_compile.h"
#include "configs/cfg_defaults.h"
#include "engine/engine_auto_ttl.h"
#include "engine/engine_pipeline.h"
#include "engine/engine_steps.h"
#include "packets/pkt.h"
#include "packets/pkt_build.h"
#include "test_framework.h"

namespace {

std::vector<std::uint8_t> make_udp(std::uint16_t dport, std::size_t payload_size) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.sport = 50000;
  spec.dport = dport;
  spec.payload = std::vector<std::uint8_t>(payload_size, 0x42);
  const auto packet = kestrel::pkt::build_udp(spec);
  CHECK(packet.has_value());
  return *packet;
}

std::vector<std::uint8_t> make_icmp_time_exceeded(const std::vector<std::uint8_t>& quoted_probe,
                                                  const std::array<std::uint8_t, 4>& router) {
  std::vector<std::uint8_t> quoted(quoted_probe.begin(), quoted_probe.begin() + 20 + 8);
  std::vector<std::uint8_t> packet(20 + 8 + quoted.size(), 0);
  packet[0] = 0x45;
  const std::uint16_t total = static_cast<std::uint16_t>(packet.size());
  packet[2] = static_cast<std::uint8_t>(total >> 8u);
  packet[3] = static_cast<std::uint8_t>(total & 0xFFu);
  packet[8] = 64;
  packet[9] = 1;
  std::copy(router.begin(), router.end(), packet.begin() + 12);
  packet[16] = 10;
  packet[17] = 0;
  packet[18] = 0;
  packet[19] = 1;
  packet[20] = 11;  // ICMP Time Exceeded
  packet[21] = 0;
  std::copy(quoted.begin(), quoted.end(), packet.begin() + 28);
  return packet;
}

std::vector<std::uint8_t> make_udp_v6(std::uint16_t dport, std::size_t payload_size) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v6;
  spec.src = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  spec.dst = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  spec.sport = 50000;
  spec.dport = dport;
  spec.payload = std::vector<std::uint8_t>(payload_size, 0x42);
  const auto packet = kestrel::pkt::build_udp(spec);
  CHECK(packet.has_value());
  return *packet;
}

std::vector<std::uint8_t> make_icmpv6_time_exceeded(const std::vector<std::uint8_t>& quoted_probe,
                                                    const std::array<std::uint8_t, 16>& router) {
  std::vector<std::uint8_t> quoted(quoted_probe.begin(), quoted_probe.begin() + 40 + 8);
  std::vector<std::uint8_t> packet(40 + 8 + quoted.size(), 0);
  packet[0] = 0x60;
  const std::uint16_t payload_len = static_cast<std::uint16_t>(packet.size() - 40);
  packet[4] = static_cast<std::uint8_t>(payload_len >> 8u);
  packet[5] = static_cast<std::uint8_t>(payload_len & 0xFFu);
  packet[6] = 58;
  packet[7] = 64;
  std::copy(router.begin(), router.end(), packet.begin() + 8);
  packet[24] = 0x20;
  packet[25] = 0x01;
  packet[26] = 0x0d;
  packet[27] = 0xb8;
  packet[39] = 1;
  packet[40] = 3;  // ICMPv6 Time Exceeded
  packet[41] = 0;
  std::copy(quoted.begin(), quoted.end(), packet.begin() + 48);
  return packet;
}

}  // namespace

TEST(auto_ttl_learns_provider_hop_and_caches) {
  kestrel::engine::AutoTtl auto_ttl;
  const auto real_bytes = make_udp(50000, 32);
  const auto real = kestrel::pkt::parse(real_bytes);
  CHECK(real.has_value());

  std::vector<kestrel::engine::AutoTtl::Probe> probes;
  CHECK(auto_ttl.plan(*real, 1000, 7, probes));
  CHECK_EQ(probes.size(), 6u);
  CHECK_EQ(probes.front().ttl, 2u);
  CHECK_EQ(probes.back().ttl, 7u);
  CHECK_EQ(auto_ttl.learned(*real, 1000).has_value(), false);
  const auto sent_probes = probes;
  auto_ttl.arm(*real, sent_probes, 1000);
  CHECK(auto_ttl.plan(*real, 1100, 7, probes) == false);  // sweep already in flight

  auto probe_bytes = [&](std::uint8_t ttl) {
    for (const auto& probe : sent_probes) {
      if (probe.ttl == ttl) {
        const auto packet =
            kestrel::engine::build_udp_probe_packet(*real, probe.payload, probe.ttl);
        CHECK(packet.has_value());
        return *packet;
      }
    }
    return std::vector<std::uint8_t>{};
  };

  // Private hop 2 is ignored (home/ISP access router); public and private
  // replies at hops 4/5 update the provider candidate.
  auto hop2 = make_icmp_time_exceeded(probe_bytes(2), {10, 0, 0, 1});
  const auto hop2_view = kestrel::pkt::parse(hop2);
  CHECK(hop2_view.has_value());
  kestrel::engine::AutoTtl::Learn learn;
  CHECK(auto_ttl.on_icmp(*hop2_view, 1200, &learn));
  CHECK(!learn.provider);
  CHECK_EQ(learn.learned_ttl, 0u);
  CHECK(!auto_ttl.learned(*real, 1200).has_value());

  auto hop4 = make_icmp_time_exceeded(probe_bytes(4), {10, 10, 0, 1});
  const auto hop4_view = kestrel::pkt::parse(hop4);
  CHECK(hop4_view.has_value());
  CHECK(auto_ttl.on_icmp(*hop4_view, 1300, &learn));
  CHECK(learn.provider);
  CHECK_EQ(learn.learned_ttl, 5u);
  CHECK(auto_ttl.learned(*real, 1300) == 5u);

  auto hop5 = make_icmp_time_exceeded(probe_bytes(5), {10, 10, 0, 2});
  const auto hop5_view = kestrel::pkt::parse(hop5);
  CHECK(hop5_view.has_value());
  CHECK(auto_ttl.on_icmp(*hop5_view, 1400, &learn));
  CHECK(learn.provider);
  CHECK_EQ(learn.learned_ttl, 6u);
  CHECK(auto_ttl.learned(*real, 1400) == 6u);

  // A public hop does not raise the provider candidate.
  auto hop6 = make_icmp_time_exceeded(probe_bytes(6), {8, 8, 8, 8});
  const auto hop6_view = kestrel::pkt::parse(hop6);
  CHECK(hop6_view.has_value());
  CHECK(auto_ttl.on_icmp(*hop6_view, 1500, &learn));
  CHECK(!learn.provider);
  CHECK(auto_ttl.learned(*real, 1500) == 6u);

  // Cached value is used until it expires; then a new sweep is allowed.
  CHECK(!auto_ttl.plan(*real, 4 * 60 * 1000, 7, probes));
  CHECK(auto_ttl.plan(*real, 6 * 60 * 1000, 7, probes));
}

TEST(auto_ttl_ignores_unmatched_icmp) {
  kestrel::engine::AutoTtl auto_ttl;
  const auto real_bytes = make_udp(50000, 32);
  const auto real = kestrel::pkt::parse(real_bytes);
  CHECK(real.has_value());
  std::vector<kestrel::engine::AutoTtl::Probe> probes;
  CHECK(auto_ttl.plan(*real, 1000, 7, probes));
  auto_ttl.arm(*real, probes, 1000);

  // A quoted UDP header with a length that is not one of our probes.
  std::vector<std::uint8_t> quoted(28, 0);
  quoted[0] = 0x45;
  quoted[9] = 17;
  quoted[12] = 10;
  quoted[15] = 1;
  quoted[16] = 10;
  quoted[19] = 2;
  quoted[20] = 0xC3;
  quoted[21] = 0x50;  // 50000
  quoted[22] = 0xC3;
  quoted[23] = 0x50;
  quoted[24] = 0x03;
  quoted[25] = 0xE8;  // 1000, not a probe length
  std::vector<std::uint8_t> packet(20 + 8 + quoted.size(), 0);
  packet[0] = 0x45;
  const std::uint16_t manual_total = static_cast<std::uint16_t>(packet.size());
  packet[2] = static_cast<std::uint8_t>(manual_total >> 8u);
  packet[3] = static_cast<std::uint8_t>(manual_total & 0xFFu);
  packet[8] = 64;
  packet[9] = 1;
  packet[12] = 10;
  packet[13] = 10;
  packet[14] = 0;
  packet[15] = 1;
  packet[20] = 11;
  std::copy(quoted.begin(), quoted.end(), packet.begin() + 28);
  const auto view = kestrel::pkt::parse(packet);
  CHECK(view.has_value());
  CHECK(!auto_ttl.on_icmp(*view, 1200));
  CHECK(!auto_ttl.learned(*real, 1200).has_value());
}

TEST(pipeline_auto_ttl_probes_then_uses_learned_ttl) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  config.strategies.clear();
  kestrel::cfg::BlobPool pool;
  pool.name = "voice";
  pool.blob_paths = {"a.bin", "b.bin"};
  pool.blobs = {std::vector<std::uint8_t>(100, 0xAA), std::vector<std::uint8_t>(120, 0xBB)};
  pool.weights = {1, 1};
  pool.repeats_min = 2;
  pool.repeats_max = 2;
  pool.ttl_min = 4;
  pool.ttl_max = 6;
  config.blob_pools.push_back(pool);
  kestrel::cfg::Strategy strategy;
  strategy.name = "voice";
  strategy.l7 = kestrel::cfg::L7::udp;
  strategy.dports = {50000};
  kestrel::cfg::Step morph;
  morph.kind = kestrel::cfg::StepKind::udp_morph;
  morph.pool = "voice";
  morph.morph_mode = kestrel::cfg::UdpMorphMode::sequence;
  morph.first = true;
  morph.pulse_ms = 100;
  morph.pulse_count = 2;
  morph.auto_ttl = true;
  strategy.steps = {morph};
  config.strategies.push_back(strategy);

  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  kestrel::engine::Pipeline pipeline(*compiled);
  const auto bytes = make_udp(50000, 32);
  const auto view = kestrel::pkt::parse(bytes);
  CHECK(view.has_value());

  CHECK(pipeline.on_packet(*view, 800, /*egress=*/true) == kestrel::engine::Verdict::hold);
  auto plans = pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK(plans[0].reason.find("auto_ttl probes=6") != std::string::npos);
  CHECK_EQ(plans[0].emissions.size(), 9u);  // 2 fakes + real + 6 probes
  CHECK_EQ(pipeline.stats().auto_ttl_probes, 6u);
  CHECK_EQ(pipeline.stats().auto_ttl_fallbacks, 1u);

  // The probe for TTL=4 is after the 2 fakes and the real datagram.
  const auto probe_view = kestrel::pkt::parse(plans[0].emissions[5].bytes);
  CHECK(probe_view.has_value());
  CHECK_EQ(probe_view->ttl, 4u);
  auto icmp_bytes = make_icmp_time_exceeded(plans[0].emissions[5].bytes, {10, 20, 0, 1});
  const auto icmp = kestrel::pkt::parse(icmp_bytes);
  CHECK(icmp.has_value());
  CHECK(pipeline.on_packet(*icmp, 0, /*egress=*/false) == kestrel::engine::Verdict::accept);
  CHECK_EQ(pipeline.stats().auto_ttl_replies, 1u);
  CHECK_EQ(pipeline.stats().auto_ttl_learned, 1u);

  // Next pulse two seconds later uses the learned TTL (hop 4 + 1 = 5) and does
  // not emit probes again.
  std::this_thread::sleep_for(std::chrono::milliseconds(120));
  CHECK(pipeline.on_packet(*view, 801, /*egress=*/true) == kestrel::engine::Verdict::hold);
  auto pulse_plans = pipeline.take_plans();
  CHECK_EQ(pulse_plans.size(), 1u);
  CHECK(pulse_plans[0].reason.find("ttl=auto(5)") != std::string::npos);
  CHECK_EQ(pulse_plans[0].emissions.size(), 3u);  // 2 fakes + real, no probes
  const auto fake_view = kestrel::pkt::parse(pulse_plans[0].emissions[0].bytes);
  CHECK(fake_view.has_value());
  CHECK_EQ(fake_view->ttl, 5u);
}

TEST(auto_ttl_learns_ipv6_ula_provider_hop) {
  kestrel::engine::AutoTtl auto_ttl;
  const auto real_bytes = make_udp_v6(50000, 32);
  const auto real = kestrel::pkt::parse(real_bytes);
  CHECK(real.has_value());
  std::vector<kestrel::engine::AutoTtl::Probe> probes;
  CHECK(auto_ttl.plan(*real, 1000, 7, probes));
  const auto sent_probes = probes;
  auto_ttl.arm(*real, sent_probes, 1000);
  for (const auto& probe : sent_probes) {
    if (probe.ttl != 4) {
      continue;
    }
    const auto packet = kestrel::engine::build_udp_probe_packet(*real, probe.payload, probe.ttl);
    CHECK(packet.has_value());
    const std::array<std::uint8_t, 16> router = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const auto icmp_bytes = make_icmpv6_time_exceeded(*packet, router);
    const auto icmp = kestrel::pkt::parse(icmp_bytes);
    CHECK(icmp.has_value());
    kestrel::engine::AutoTtl::Learn learn;
    CHECK(auto_ttl.on_icmp(*icmp, 1200, &learn));
    CHECK(learn.provider);
    CHECK_EQ(learn.learned_ttl, 5u);
    CHECK(auto_ttl.learned(*real, 1200) == 5u);
    return;
  }
  CHECK(false);
}
