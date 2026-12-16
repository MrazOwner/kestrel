#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <vector>

#include "configs/cfg_defaults.h"
#include "configs/cfg_do.h"
#include "configs/cfg_toml.h"
#include "engine/engine_pipeline.h"
#include "packets/pkt.h"
#include "packets/pkt_build.h"
#include "packets/pkt_tcp.h"
#include "quic/quic_crypto.h"
#include "test_framework.h"
#include "tls_test_util.h"
#include "util/time.h"

namespace {

struct FlowHarness {
  struct Built {
    std::unique_ptr<kestrel::cfg::CompiledConfig> compiled;
    std::unique_ptr<kestrel::engine::Pipeline> pipeline;
  };

  kestrel::cfg::Config config;
  Built built;
  kestrel::engine::Pipeline& pipeline;
  std::uint16_t sport{50000};
  std::uint32_t seq{1000};

  static Built make_built(const kestrel::cfg::Config& cfg) {
    const auto result = kestrel::cfg::compile(cfg);
    CHECK(result.has_value());
    Built built;
    built.compiled = std::make_unique<kestrel::cfg::CompiledConfig>(*result);
    built.pipeline = std::make_unique<kestrel::engine::Pipeline>(*built.compiled);
    return built;
  }

  explicit FlowHarness(kestrel::cfg::Config cfg = kestrel::cfg::make_default())
      : config(std::move(cfg)), built(make_built(config)), pipeline(*built.pipeline) {}

  kestrel::engine::Verdict feed(const std::vector<std::uint8_t>& chunk, std::uint32_t id) {
    kestrel::pkt::BuildSpec spec;
    spec.version = kestrel::pkt::IpVersion::v4;
    spec.src = {10, 0, 0, 1};
    spec.dst = {10, 0, 0, 2};
    spec.sport = sport;
    spec.dport = 443;
    spec.seq = seq;
    spec.ack = 1;
    spec.flags = 0x18;
    spec.payload = chunk;
    const auto packet = kestrel::pkt::build_tcp(spec);
    CHECK(packet.has_value());
    const auto view = kestrel::pkt::parse(*packet);
    CHECK(view.has_value());
    seq += static_cast<std::uint32_t>(chunk.size());
    return pipeline.on_packet(*view, id, /*egress=*/true);
  }
};

std::vector<std::uint8_t> slice(const std::vector<std::uint8_t>& data, std::size_t offset,
                                std::size_t length) {
  return std::vector<std::uint8_t>(data.begin() + static_cast<std::ptrdiff_t>(offset),
                                   data.begin() + static_cast<std::ptrdiff_t>(offset + length));
}

void expect_accept(kestrel::engine::Verdict verdict) {
  CHECK(verdict == kestrel::engine::Verdict::accept);
}

}  // namespace

TEST(pipeline_holds_and_reassembles_split_client_hello) {
  // Padding keeps the first segment long enough for the SNI split offset.
  const auto hello = kestrel::testutil::build_client_hello("split.example", 512);
  FlowHarness harness;
  const std::size_t first = hello.size() / 3;
  const std::size_t second = 2 * hello.size() / 3;

  CHECK(harness.feed(slice(hello, 0, first), 1) == kestrel::engine::Verdict::hold);
  CHECK(harness.feed(slice(hello, first, second - first), 2) == kestrel::engine::Verdict::hold);
  expect_accept(harness.feed(slice(hello, second, hello.size() - second), 3));

  const auto stats = harness.pipeline.stats();
  CHECK_EQ(stats.held, 2u);
  CHECK_EQ(stats.hello_ok, 1u);
  CHECK_EQ(stats.strategies_matched, 1u);
  CHECK_EQ(stats.split_plans, 1u);

  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK_EQ(plans[0].emissions.size(), 3u);  // fake + 2 split segments
  CHECK_EQ(plans[0].drop_ids.size(), 1u);
  CHECK_EQ(plans[0].drop_ids[0], 1u);
  CHECK_EQ(plans[0].accept_ids.size(), 1u);
  CHECK_EQ(plans[0].accept_ids[0], 2u);
  CHECK(harness.pipeline.take_releases().empty());
}

TEST(pipeline_handles_client_hello_in_one_packet) {
  const auto hello = kestrel::testutil::build_client_hello("single.example");
  FlowHarness harness;
  // The packet is held so the executor can replace it with split segments.
  CHECK(harness.feed(hello, 7) == kestrel::engine::Verdict::hold);
  const auto stats = harness.pipeline.stats();
  CHECK_EQ(stats.hello_ok, 1u);
  CHECK_EQ(stats.split_plans, 1u);

  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK_EQ(plans[0].emissions.size(), 3u);  // fake + 2 split segments
  CHECK_EQ(plans[0].drop_ids[0], 7u);
  CHECK(plans[0].accept_ids.empty());
  CHECK(harness.pipeline.take_releases().empty());
}

TEST(pipeline_releases_held_packets_on_timeout) {
  const auto hello = kestrel::testutil::build_client_hello("slow.example", 512);
  FlowHarness harness;
  const std::size_t first = hello.size() / 2;
  CHECK(harness.feed(slice(hello, 0, first), 10) == kestrel::engine::Verdict::hold);
  CHECK_EQ(harness.pipeline.stats().held, 1u);

  harness.pipeline.expire(kestrel::time::monotonic_ms() + 5000);
  CHECK_EQ(harness.pipeline.stats().hold_timeouts, 1u);
  const auto releases = harness.pipeline.take_releases();
  CHECK_EQ(releases.size(), 1u);
  CHECK_EQ(releases[0], 10u);
}

TEST(pipeline_aborts_on_gap) {
  const auto hello = kestrel::testutil::build_client_hello("gap.example", 512);
  FlowHarness harness;
  const std::size_t first = hello.size() / 3;
  CHECK(harness.feed(slice(hello, 0, first), 20) == kestrel::engine::Verdict::hold);
  // Skip a chunk: a real sequence gap must abort the flow, not hang.
  harness.seq += 500;
  expect_accept(harness.feed(slice(hello, 2 * first, first), 21));
  CHECK_EQ(harness.pipeline.stats().gap_aborts, 1u);
  const auto releases = harness.pipeline.take_releases();
  CHECK_EQ(releases.size(), 1u);
  CHECK_EQ(releases[0], 20u);
}

TEST(pipeline_passes_through_non_tls_payload) {
  const std::string request = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
  const std::vector<std::uint8_t> payload(request.begin(), request.end());
  FlowHarness harness;

  kestrel::cfg::Config config = kestrel::cfg::make_default();
  config.strategies[0].l7 = kestrel::cfg::L7::http;
  FlowHarness http_harness(std::move(config));
  expect_accept(http_harness.feed(payload, 30));
  CHECK_EQ(http_harness.pipeline.stats().strategies_matched, 1u);

  const std::vector<std::uint8_t> binary = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x01};
  FlowHarness plain;
  expect_accept(plain.feed(binary, 31));
  CHECK_EQ(plain.pipeline.stats().held, 0u);
}

TEST(pipeline_aborts_malformed_client_hello) {
  auto hello = kestrel::testutil::build_client_hello("broken.example");
  // Corrupt the handshake length so the record and handshake disagree.
  hello[6] = 0x7F;
  hello[7] = 0xFF;
  hello[8] = 0xFF;

  FlowHarness harness;
  expect_accept(harness.feed(hello, 40));
  CHECK_EQ(harness.pipeline.stats().hello_malformed, 1u);
  CHECK(harness.pipeline.take_releases().empty());
}

TEST(pipeline_matches_strategy_by_sni) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  config.strategies[0].hosts = {"example.com"};
  config.strategies[0].name = "for-example";

  FlowHarness matching(std::move(config));
  const auto hello = kestrel::testutil::build_client_hello("cdn.example.com");
  CHECK(matching.feed(hello, 50) == kestrel::engine::Verdict::hold);
  CHECK_EQ(matching.pipeline.stats().strategies_matched, 1u);
  CHECK_EQ(matching.pipeline.stats().split_plans, 1u);

  kestrel::cfg::Config other_config = kestrel::cfg::make_default();
  other_config.strategies[0].hosts = {"example.com"};
  FlowHarness non_matching(std::move(other_config));
  const auto other_hello = kestrel::testutil::build_client_hello("other.org");
  expect_accept(non_matching.feed(other_hello, 51));
  CHECK_EQ(non_matching.pipeline.stats().strategies_matched, 0u);
}

TEST(pipeline_release_all_at_shutdown) {
  const auto hello = kestrel::testutil::build_client_hello("shutdown.example", 1024);
  FlowHarness harness;
  const std::size_t first = hello.size() / 4;
  CHECK(harness.feed(slice(hello, 0, first), 60) == kestrel::engine::Verdict::hold);
  CHECK(harness.feed(slice(hello, first, first), 61) == kestrel::engine::Verdict::hold);

  harness.pipeline.release_all();
  const auto releases = harness.pipeline.take_releases();
  CHECK_EQ(releases.size(), 2u);
}

TEST(pipeline_resplits_kernel_retransmission) {
  const auto hello = kestrel::testutil::build_client_hello("retrans.example");
  FlowHarness harness;

  // First packet: held and replaced by split emissions.
  const std::uint32_t base = harness.seq;
  CHECK(harness.feed(hello, 70) == kestrel::engine::Verdict::hold);
  const auto first_plans = harness.pipeline.take_plans();
  CHECK_EQ(first_plans.size(), 1u);
  CHECK_EQ(first_plans[0].drop_ids[0], 70u);

  // The kernel retransmits the dropped segment (TLP/fast retransmit). It must be
  // split again, never passed through as a full ClientHello.
  harness.seq = base;
  CHECK(harness.feed(hello, 71) == kestrel::engine::Verdict::hold);
  const auto retransmit_plans = harness.pipeline.take_plans();
  CHECK_EQ(retransmit_plans.size(), 1u);
  CHECK_EQ(retransmit_plans[0].emissions.size(), 2u);
  CHECK_EQ(retransmit_plans[0].drop_ids[0], 71u);
  CHECK(harness.pipeline.stats().split_plans >= 2u);

  // A retransmission outside the desynced range is passed through untouched.
  harness.seq = base + 10'000;
  CHECK(harness.feed(hello, 72) == kestrel::engine::Verdict::accept);
  CHECK(harness.pipeline.take_plans().empty());
}

namespace {

kestrel::engine::Verdict feed_inbound(FlowHarness& harness, std::uint16_t flags, std::uint32_t ack,
                                      std::uint32_t id) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 2};  // server
  spec.dst = {10, 0, 0, 1};  // client
  spec.sport = 443;
  spec.dport = harness.sport;
  spec.seq = 9000;
  spec.ack = ack;
  spec.flags = flags;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  return harness.pipeline.on_packet(*view, id, /*egress=*/false);
}

}  // namespace

TEST(pipeline_emits_fake_before_split_and_arms_shield) {
  const auto hello = kestrel::testutil::build_client_hello("fake-layer.example");
  FlowHarness harness;
  CHECK(harness.feed(hello, 90) == kestrel::engine::Verdict::hold);

  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK_EQ(plans[0].emissions.size(), 3u);  // fake first, then 2 split segments
  CHECK(harness.pipeline.stats().fakes_armed == 1u);
  CHECK(plans[0].reason.find("fake(") != std::string::npos);

  // The first emission must be the fake: low TTL, broken checksum, TLS payload.
  const auto fake_view = kestrel::pkt::parse(plans[0].emissions[0].bytes);
  CHECK(fake_view.has_value());
  CHECK_EQ(fake_view->ttl, 8);  // default fake_ttl
  const auto fake_tcp =
      kestrel::pkt::tcp_parse(fake_view->l4_bytes(), fake_view->l3_len - fake_view->l4_offset);
  CHECK(fake_tcp.has_value());
  const auto fake_seq = fake_tcp->seq;

  // A server RST caused by the fake must be dropped by the shield.
  CHECK(feed_inbound(harness, 0x04, 0, 91) == kestrel::engine::Verdict::drop);
  CHECK_EQ(harness.pipeline.stats().shield_drops, 1u);

  // An ACK covering the fake sequence is a leak signal.
  const auto fake_len = static_cast<std::uint32_t>(fake_view->payload_len);
  CHECK(feed_inbound(harness, 0x10, fake_seq + fake_len, 92) == kestrel::engine::Verdict::accept);
  CHECK_EQ(harness.pipeline.stats().fake_leaks, 1u);
}

TEST(pipeline_switches_strategy_for_host_after_rst) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  kestrel::cfg::Strategy second = config.strategies[0];
  second.name = "second";
  config.strategies.push_back(second);
  FlowHarness harness(std::move(config));

  const auto hello = kestrel::testutil::build_client_hello("fail.example");
  CHECK(harness.feed(hello, 200) == kestrel::engine::Verdict::hold);
  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  const auto first_explanation = harness.pipeline.last_explanation();
  CHECK(first_explanation.has_value());
  CHECK_EQ(first_explanation->strategy, std::string("default"));

  // The server resets the connection: the shield drops the RST and the host is
  // marked as failing for the current strategy.
  CHECK(feed_inbound(harness, 0x04, 0, 201) == kestrel::engine::Verdict::drop);
  CHECK_EQ(harness.pipeline.stats().shield_drops, 1u);

  // A new connection to the same host must start with the next strategy.
  harness.sport = 50011;
  harness.seq = 777777;
  CHECK(harness.feed(hello, 202) == kestrel::engine::Verdict::hold);
  const auto second_explanation = harness.pipeline.last_explanation();
  CHECK(second_explanation.has_value());
  CHECK_EQ(second_explanation->strategy, std::string("second"));
  CHECK(harness.pipeline.stats().fallback_switches >= 1u);
}

TEST(pipeline_reports_success_signal_on_server_data) {
  const auto hello = kestrel::testutil::build_client_hello("ok.example");
  FlowHarness harness;
  CHECK(harness.feed(hello, 210) == kestrel::engine::Verdict::hold);

  // Server sends application data: the strategy worked, fallback is reset.
  auto spec = kestrel::pkt::BuildSpec{};
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 2};
  spec.dst = {10, 0, 0, 1};
  spec.sport = 443;
  spec.dport = harness.sport;
  spec.seq = 9000;
  spec.ack = 1000;
  spec.flags = 0x18;
  const std::vector<std::uint8_t> data = {1, 2, 3};
  spec.payload = data;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK(harness.pipeline.on_packet(*view, 211, /*egress=*/false) ==
        kestrel::engine::Verdict::accept);
}

namespace {

std::optional<kestrel::engine::Verdict> feed_corrupted_rst(FlowHarness& harness, std::uint32_t id) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 2};
  spec.dst = {10, 0, 0, 1};
  spec.sport = 443;
  spec.dport = harness.sport;
  spec.seq = 9000;
  spec.ack = 0;
  spec.flags = 0x04;  // RST
  auto packet = kestrel::pkt::build_tcp(spec);
  if (!packet.has_value()) {
    return std::nullopt;
  }
  (*packet)[36] = static_cast<std::uint8_t>((*packet)[36] ^ 0xFFu);  // break TCP checksum
  const auto view = kestrel::pkt::parse(*packet);
  if (!view.has_value()) {
    return std::nullopt;
  }
  return harness.pipeline.on_packet(*view, id, /*egress=*/false);
}

}  // namespace

TEST(pipeline_drops_injected_rst_with_bad_checksum) {
  FlowHarness harness;
  const std::vector<std::uint8_t> request = [] {
    const std::string text = "GET / HTTP/1.1\r\nHost: filter.example\r\n\r\n";
    return std::vector<std::uint8_t>(text.begin(), text.end());
  }();
  CHECK(harness.feed(request, 300) == kestrel::engine::Verdict::accept);

  // A valid RST is accepted (and reported as a failure signal), but an RST with
  // a broken checksum never came from a real TCP stack: drop it.
  const auto corrupted = feed_corrupted_rst(harness, 301);
  CHECK(corrupted.has_value());
  if (corrupted.has_value()) {
    CHECK(*corrupted == kestrel::engine::Verdict::drop);
  }
  CHECK_EQ(harness.pipeline.stats().filtered_rst, 1u);
}

TEST(pipeline_drops_icmp_redirect) {
  FlowHarness harness;
  // IPv4 + ICMP redirect (type 5): 20-byte IP header + 8 ICMP bytes.
  std::vector<std::uint8_t> bytes = {
      0x45, 0x00, 0x00, 0x1C, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 0x0A, 0x00,
      0x00, 0x01, 0x0A, 0x00, 0x00, 0x02, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  };
  const auto view = kestrel::pkt::parse(bytes);
  CHECK(view.has_value());
  CHECK(harness.pipeline.on_packet(*view, 302, /*egress=*/false) == kestrel::engine::Verdict::drop);
  CHECK_EQ(harness.pipeline.stats().filtered_redirect, 1u);
}

TEST(pipeline_repeats_fake_when_requested) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  std::size_t fake_index = config.strategies[0].steps.size();
  for (std::size_t i = 0; i < config.strategies[0].steps.size(); ++i) {
    if (config.strategies[0].steps[i].kind == kestrel::cfg::StepKind::fake) {
      fake_index = i;
      break;
    }
  }
  CHECK(fake_index < config.strategies[0].steps.size());
  config.strategies[0].steps[fake_index].repeats = 3;
  FlowHarness harness(std::move(config));

  const auto hello = kestrel::testutil::build_client_hello("repeat.example");
  CHECK(harness.feed(hello, 400) == kestrel::engine::Verdict::hold);
  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  // 3 fake copies + 2 split segments.
  CHECK_EQ(plans[0].emissions.size(), 5u);
  CHECK(plans[0].reason.find("fake(") != std::string::npos);
}

namespace {

kestrel::cfg::Config config_with_dpi(const std::string& dpi) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  config.strategies[0].dpi = dpi;
  return config;
}

}  // namespace

TEST(pipeline_stateless_dpi_skips_the_fake) {
  FlowHarness harness(config_with_dpi("stateless"));
  const auto hello = kestrel::testutil::build_client_hello("stateless.example");
  CHECK(harness.feed(hello, 500) == kestrel::engine::Verdict::hold);
  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK_EQ(plans[0].emissions.size(), 2u);  // split only, no fake
  CHECK_EQ(harness.pipeline.stats().fakes_armed, 0u);
}

TEST(pipeline_checksum_aware_dpi_replaces_badsum_with_md5) {
  FlowHarness harness(config_with_dpi("checksum-aware"));
  const auto hello = kestrel::testutil::build_client_hello("cksum.example");
  CHECK(harness.feed(hello, 501) == kestrel::engine::Verdict::hold);
  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK(plans[0].reason.find("md5sig") != std::string::npos);
  CHECK(plans[0].reason.find("badsum") == std::string::npos);
}

TEST(pipeline_reassembling_dpi_no_longer_rewrites_split_into_tlsrec) {
  // dpi classes must not silently change the strategy: on-path tlsrec breaks
  // TCP sequencing, so the configured split is used as written.
  FlowHarness harness(config_with_dpi("reassembling"));
  const auto hello = kestrel::testutil::build_client_hello("reasm.example");
  CHECK(harness.feed(hello, 502) == kestrel::engine::Verdict::hold);
  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK(plans[0].reason.find("split") != std::string::npos);
  CHECK(plans[0].reason.find("tlsrec") == std::string::npos);
}

TEST(pipeline_fake_delay_is_carried_into_the_plan) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  for (kestrel::cfg::Step& step : config.strategies[0].steps) {
    if (step.kind == kestrel::cfg::StepKind::fake) {
      step.delay_us = 1200;
    }
  }
  FlowHarness harness(std::move(config));
  const auto hello = kestrel::testutil::build_client_hello("delay.example");
  CHECK(harness.feed(hello, 503) == kestrel::engine::Verdict::hold);
  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK_EQ(plans[0].delay_after_first_us, 1200u);
}

namespace {

kestrel::cfg::Config quic_config(const std::string& pipeline) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  config.strategies.clear();
  kestrel::cfg::Strategy strategy;
  strategy.name = "quic";
  strategy.l7 = kestrel::cfg::L7::quic;
  strategy.dports = {8443};
  kestrel::cfg::DoError error;
  const auto steps = kestrel::cfg::parse_do(pipeline, error);
  CHECK(steps.has_value());
  strategy.steps = *steps;
  config.strategies.push_back(strategy);
  return config;
}

std::vector<std::uint8_t> make_udp(std::uint16_t dport, std::size_t payload_size) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.sport = 50000;
  spec.dport = dport;
  std::vector<std::uint8_t> payload(payload_size, 0x42);
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_udp(spec);
  CHECK(packet.has_value());
  return *packet;
}

std::vector<std::uint8_t> make_udp_reply(std::uint16_t sport, std::size_t payload_size) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 2};
  spec.dst = {10, 0, 0, 1};
  spec.sport = sport;
  spec.dport = 50000;
  std::vector<std::uint8_t> payload(payload_size, 0x24);
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_udp(spec);
  CHECK(packet.has_value());
  return *packet;
}

}  // namespace

TEST(pipeline_udp_quic_block_drops_the_datagram) {
  const auto config = quic_config("quic-block");
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  kestrel::engine::Pipeline pipeline(*compiled);
  const auto bytes = make_udp(8443, 32);
  const auto view = kestrel::pkt::parse(bytes);
  CHECK(view.has_value());
  CHECK(pipeline.on_packet(*view, 600, /*egress=*/true) == kestrel::engine::Verdict::drop);
  CHECK_EQ(pipeline.stats().blocked, 1u);
  CHECK(pipeline.take_plans().empty());
}

TEST(pipeline_udp_ipfrag_builds_two_fragments) {
  const auto config = quic_config("ipfrag(abs:16)");
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  kestrel::engine::Pipeline pipeline(*compiled);
  const auto bytes = make_udp(8443, 32);
  const auto view = kestrel::pkt::parse(bytes);
  CHECK(view.has_value());
  CHECK(pipeline.on_packet(*view, 601, /*egress=*/true) == kestrel::engine::Verdict::hold);
  const auto plans = pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK_EQ(plans[0].emissions.size(), 2u);
  CHECK_EQ(plans[0].drop_ids.size(), 1u);
}

TEST(pipeline_udp_tamper_corrupts_one_byte) {
  const auto config = quic_config("tamper(abs:8)");
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  kestrel::engine::Pipeline pipeline(*compiled);
  const auto bytes = make_udp(8443, 32);
  const auto view = kestrel::pkt::parse(bytes);
  CHECK(view.has_value());
  CHECK(pipeline.on_packet(*view, 602, /*egress=*/true) == kestrel::engine::Verdict::hold);
  const auto plans = pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK_EQ(plans[0].emissions.size(), 1u);
  const auto tampered = kestrel::pkt::parse(plans[0].emissions[0].bytes);
  CHECK(tampered.has_value());
  CHECK(tampered->payload()[8] != view->payload()[8]);
}

TEST(pipeline_udp_fake_first_only_emits_once) {
  const auto config = quic_config("udp-fake(pattern=0011223344556677, repeats=2, first)");
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  kestrel::engine::Pipeline pipeline(*compiled);
  const auto bytes = make_udp(8443, 32);
  const auto view = kestrel::pkt::parse(bytes);
  CHECK(view.has_value());

  CHECK(pipeline.on_packet(*view, 610, /*egress=*/true) == kestrel::engine::Verdict::hold);
  auto plans = pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK_EQ(plans[0].emissions.size(), 3u);
  CHECK_EQ(plans[0].fakes, 2u);
  CHECK_EQ(pipeline.flow_count(), 1u);

  // The same 5-tuple must pass untouched afterwards.
  CHECK(pipeline.on_packet(*view, 611, /*egress=*/true) == kestrel::engine::Verdict::accept);
  CHECK(pipeline.take_plans().empty());
  CHECK_EQ(pipeline.flow_count(), 1u);
  CHECK_EQ(pipeline.stats().fakes_armed, 2u);
}

TEST(pipeline_udp_fake_without_first_runs_every_datagram) {
  const auto config = quic_config("udp-fake(pattern=0011223344556677, repeats=2)");
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  kestrel::engine::Pipeline pipeline(*compiled);
  const auto bytes = make_udp(8443, 32);
  const auto view = kestrel::pkt::parse(bytes);
  CHECK(view.has_value());

  CHECK(pipeline.on_packet(*view, 620, /*egress=*/true) == kestrel::engine::Verdict::hold);
  CHECK_EQ(pipeline.take_plans()[0].emissions.size(), 3u);
  CHECK(pipeline.on_packet(*view, 621, /*egress=*/true) == kestrel::engine::Verdict::hold);
  CHECK_EQ(pipeline.take_plans()[0].emissions.size(), 3u);
  CHECK_EQ(pipeline.flow_count(), 0u);
  CHECK_EQ(pipeline.stats().fakes_armed, 4u);
}

TEST(pipeline_voice_guard_rearms_after_inbound_silence) {
  auto config = quic_config("udp-fake(pattern=0011223344556677, repeats=2, first)");
  config.voice_guard.enabled = true;
  config.voice_guard.silence_ms = 100;
  config.voice_guard.min_packets = 2;
  config.voice_guard.cooldown_ms = 0;
  config.voice_guard.max_rearms = 1;
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  kestrel::engine::Pipeline pipeline(*compiled);
  const auto bytes = make_udp(8443, 32);
  const auto view = kestrel::pkt::parse(bytes);
  CHECK(view.has_value());

  CHECK(pipeline.on_packet(*view, 630, /*egress=*/true) == kestrel::engine::Verdict::hold);
  CHECK_EQ(pipeline.take_plans()[0].emissions.size(), 3u);
  // The second packet arrives immediately: still first-only, no rearm.
  CHECK(pipeline.on_packet(*view, 631, /*egress=*/true) == kestrel::engine::Verdict::accept);
  CHECK(pipeline.take_plans().empty());
  CHECK_EQ(pipeline.stats().voice_rearms, 0u);
  CHECK_EQ(pipeline.stats().voice_stalls, 0u);

  // Outgoing continues but the server is silent for longer than silence_ms.
  std::this_thread::sleep_for(std::chrono::milliseconds(120));
  CHECK(pipeline.on_packet(*view, 632, /*egress=*/true) == kestrel::engine::Verdict::hold);
  auto plans = pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK_EQ(plans[0].emissions.size(), 3u);
  CHECK_EQ(pipeline.stats().voice_stalls, 1u);
  CHECK_EQ(pipeline.stats().voice_rearms, 1u);
  CHECK_EQ(pipeline.flow_count(), 1u);

  // max_rearms=1: another silent packet must pass without fakes.
  std::this_thread::sleep_for(std::chrono::milliseconds(120));
  CHECK(pipeline.on_packet(*view, 633, /*egress=*/true) == kestrel::engine::Verdict::accept);
  CHECK_EQ(pipeline.stats().voice_rearms, 1u);
  CHECK_EQ(pipeline.stats().voice_stalls, 1u);
}

TEST(pipeline_voice_guard_inbound_traffic_resets_stall) {
  auto config = quic_config("udp-fake(pattern=0011223344556677, repeats=2, first)");
  config.voice_guard.enabled = true;
  config.voice_guard.silence_ms = 300;
  config.voice_guard.min_packets = 1;
  config.voice_guard.cooldown_ms = 0;
  config.voice_guard.max_rearms = 2;
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  kestrel::engine::Pipeline pipeline(*compiled);
  const auto bytes = make_udp(8443, 32);
  const auto view = kestrel::pkt::parse(bytes);
  CHECK(view.has_value());
  CHECK(pipeline.on_packet(*view, 640, /*egress=*/true) == kestrel::engine::Verdict::hold);
  CHECK_EQ(pipeline.take_plans()[0].emissions.size(), 3u);

  // A server reply keeps the flow healthy even after a long pause.
  const auto reply_bytes = make_udp_reply(8443, 32);
  const auto reply = kestrel::pkt::parse(reply_bytes);
  CHECK(reply.has_value());
  CHECK(pipeline.on_packet(*reply, 641, /*egress=*/false) == kestrel::engine::Verdict::accept);
  std::this_thread::sleep_for(std::chrono::milliseconds(150));
  CHECK(pipeline.on_packet(*view, 642, /*egress=*/true) == kestrel::engine::Verdict::accept);
  CHECK_EQ(pipeline.stats().voice_stalls, 0u);
  CHECK_EQ(pipeline.stats().voice_rearms, 0u);
}

TEST(pipeline_rewrites_mss_on_syn) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  config.strategies.clear();
  kestrel::cfg::Strategy mss_strategy;
  mss_strategy.name = "mss";
  mss_strategy.l7 = kestrel::cfg::L7::any;
  mss_strategy.dports = {443};
  kestrel::cfg::Step mss_step;
  mss_step.kind = kestrel::cfg::StepKind::mss;
  mss_step.mss = 1300;
  mss_strategy.steps = {mss_step};
  config.strategies.push_back(mss_strategy);
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  kestrel::engine::Pipeline pipeline(*compiled);

  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.sport = 50000;
  spec.dport = 443;
  spec.seq = 100;
  spec.flags = 0x02;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  CHECK(pipeline.on_packet(*view, 700, /*egress=*/true) == kestrel::engine::Verdict::hold);
  const auto plans = pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK_EQ(plans[0].emissions.size(), 1u);
  const auto rewritten = kestrel::pkt::parse(plans[0].emissions[0].bytes);
  CHECK(rewritten.has_value());
  const auto tcp =
      kestrel::pkt::tcp_parse(rewritten->l4_bytes(), rewritten->l3_len - rewritten->l4_offset);
  CHECK(tcp.has_value());
  CHECK(tcp->has_mss);
  CHECK_EQ(tcp->mss, 1300);
}

TEST(pipeline_skips_oversized_fake_and_keeps_the_split) {
  // Real ClientHellos are ~2 KB: a real-ch fake of that size cannot be sent as
  // one raw packet, so it must be skipped while the split plan still applies.
  const auto hello = kestrel::testutil::build_client_hello("big.example", 1900);
  CHECK(hello.size() > 1200);
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  for (kestrel::cfg::Step& step : config.strategies[0].steps) {
    if (step.kind == kestrel::cfg::StepKind::fake) {
      step.source = "real-ch";
    }
  }
  FlowHarness harness(std::move(config));
  CHECK(harness.feed(hello, 900) == kestrel::engine::Verdict::hold);
  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK_EQ(harness.pipeline.stats().fakes_armed, 0u);
  // Split chunks only: 63-byte head + the rest chunked at 1400.
  CHECK(plans[0].emissions.size() >= 2u);
  CHECK(plans[0].reason.find("split@") != std::string::npos);
}

TEST(pipeline_quic_decrypts_initial_and_matches_domain_lists) {
  // A crypto-valid Initial with SNI www.youtube.com: the pipeline must decrypt
  // it (keys derive from DCID), match the domain list and build a quic-desync plan.
  const auto initial = kestrel::quic::build_fake_initial("www.youtube.com");
  CHECK(initial.has_value());

  const std::string text = R"CFG(
schema_version = 2

[lists]
youtube = ["youtube.com"]

[strategy.youtube_quic]
lists = ["youtube"]
l7 = "quic"
dports = [443]
do = "quic-desync(fake_ttl=4, repeats=1, at=abs:64)"
)CFG";
  const auto config = kestrel::cfg::parse_config(text, "quic.toml");
  CHECK(config.has_value());
  const auto compiled = kestrel::cfg::compile(*config);
  CHECK(compiled.has_value());
  kestrel::engine::Pipeline pipeline(*compiled);

  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.sport = 50000;
  spec.dport = 443;
  spec.payload = *initial;
  const auto packet = kestrel::pkt::build_udp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  CHECK(pipeline.on_packet(*view, 800, /*egress=*/true) == kestrel::engine::Verdict::hold);
  const auto plans = pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK(plans[0].reason.find("quic-desync") != std::string::npos);
  CHECK(plans[0].reason.find("sni=www.youtube.com") != std::string::npos);
  const auto explanation = pipeline.last_explanation();
  CHECK(explanation.has_value());
  CHECK_EQ(explanation->strategy, std::string("youtube_quic"));
  CHECK_EQ(explanation->host, std::string("www.youtube.com"));
}

TEST(pipeline_multi_split_reverses_the_whole_client_hello) {
  const auto hello = kestrel::testutil::build_client_hello("www.youtube.com", 1900);
  CHECK(hello.size() > 1400);

  const std::string text = R"CFG(
schema_version = 2

[strategy.youtube_tls]
l7 = "tls"
dports = [443]
do = "split(at=sni_mid) -> split(at=sni_mid+3) -> disorder"
)CFG";
  const auto config = kestrel::cfg::parse_config(text, "multi.toml");
  CHECK(config.has_value());
  FlowHarness harness(*config);

  // The ClientHello spans two TCP segments: hold the first, plan on completion.
  const std::size_t first_len = 1428;
  CHECK(harness.feed(slice(hello, 0, first_len), 800) == kestrel::engine::Verdict::hold);
  const auto second = harness.feed(slice(hello, first_len, hello.size() - first_len), 900);
  CHECK(second == kestrel::engine::Verdict::hold);
  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK(plans[0].reason.find("multi-split") != std::string::npos);
  CHECK(plans[0].reason.find("disorder") != std::string::npos);
  CHECK_EQ(plans[0].drop_ids.size(), 2u);  // both original CH segments are dropped

  // Emissions cover exactly the ClientHello, chunked and in reverse order.
  std::size_t total = 0;
  std::uint32_t previous_seq = 0;
  bool first = true;
  for (const auto& emission : plans[0].emissions) {
    const auto view = kestrel::pkt::parse(emission.bytes);
    CHECK(view.has_value());
    const auto tcp = kestrel::pkt::tcp_parse(view->l4_bytes(), view->l3_len - view->l4_offset);
    CHECK(tcp.has_value());
    CHECK(view->payload_len <= 1200u);  // fits a 1280-byte path (IPv6 min MTU)
    total += view->payload_len;
    if (!first) {
      CHECK(tcp->seq < previous_seq);  // disorder sends the tail first
    }
    previous_seq = tcp->seq;
    first = false;
  }
  std::fprintf(stderr, "seqovl debug total=%zu pieces=%zu\n", total, plans[0].emissions.size());
  CHECK_EQ(total, hello.size());
}

TEST(pipeline_tlsrec_translates_seq_and_ack) {
  const auto hello = kestrel::testutil::build_client_hello("www.youtube.com", 1500);
  const std::string text = R"CFG(
schema_version = 2

[strategy.tls]
l7 = "tls"
dports = [443]
do = "tlsrec(at=sni)"
)CFG";
  const auto config = kestrel::cfg::parse_config(text, "tlsrec.toml");
  CHECK(config.has_value());
  FlowHarness harness(*config);
  const std::uint32_t client_isn = harness.seq;
  CHECK(harness.feed(slice(hello, 0, 1400), 800) == kestrel::engine::Verdict::hold);
  CHECK(harness.feed(slice(hello, 1400, hello.size() - 1400), 900) ==
        kestrel::engine::Verdict::hold);
  auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK_EQ(plans[0].seq_delta, 5u);
  CHECK(plans[0].emissions.size() >= 2u);
  const auto registered = harness.pipeline.take_tlsrec_flows();
  CHECK_EQ(registered.size(), 1u);
  CHECK_EQ(registered[0].sport, 50000u);
  CHECK_EQ(harness.pipeline.stats().tlsrec_flows, 1u);
  // Subsequent client data gets seq += 5.
  const std::uint32_t data_seq = harness.seq;
  const auto data = harness.feed({1, 2, 3, 4}, 910);
  CHECK(data == kestrel::engine::Verdict::accept);
  const auto rewritten = harness.pipeline.take_replacement(910);
  CHECK(rewritten.has_value());
  const auto rewritten_view = kestrel::pkt::parse(*rewritten);
  CHECK(rewritten_view.has_value());
  const auto rewritten_tcp = kestrel::pkt::tcp_parse(
      rewritten_view->l4_bytes(), rewritten_view->l3_len - rewritten_view->l4_offset);
  CHECK(rewritten_tcp.has_value());
  CHECK_EQ(rewritten_tcp->seq, data_seq + 5u);
  CHECK_EQ(harness.pipeline.stats().tlsrec_seq_rewrites, 1u);

  // Pure client ACK also carries the shifted snd_nxt.
  kestrel::pkt::BuildSpec ack_spec;
  ack_spec.version = kestrel::pkt::IpVersion::v4;
  ack_spec.src = {10, 0, 0, 1};
  ack_spec.dst = {10, 0, 0, 2};
  ack_spec.sport = 50000;
  ack_spec.dport = 443;
  ack_spec.seq = harness.seq;
  ack_spec.ack = 5000;
  ack_spec.flags = 0x10;
  const auto ack_packet = kestrel::pkt::build_tcp(ack_spec);
  CHECK(ack_packet.has_value());
  const auto ack_view = kestrel::pkt::parse(*ack_packet);
  CHECK(ack_view.has_value());
  CHECK(harness.pipeline.on_packet(*ack_view, 911, /*egress=*/true) ==
        kestrel::engine::Verdict::accept);
  const auto rewritten_ack = harness.pipeline.take_replacement(911);
  CHECK(rewritten_ack.has_value());
  const auto rewritten_ack_view = kestrel::pkt::parse(*rewritten_ack);
  CHECK(rewritten_ack_view.has_value());
  const auto rewritten_ack_tcp = kestrel::pkt::tcp_parse(
      rewritten_ack_view->l4_bytes(), rewritten_ack_view->l3_len - rewritten_ack_view->l4_offset);
  CHECK(rewritten_ack_tcp.has_value());
  CHECK_EQ(rewritten_ack_tcp->seq, harness.seq + 5u);

  // Server ACK for the rewritten ClientHello is shifted back by 5.
  kestrel::pkt::BuildSpec server_spec;
  server_spec.version = kestrel::pkt::IpVersion::v4;
  server_spec.src = {10, 0, 0, 2};
  server_spec.dst = {10, 0, 0, 1};
  server_spec.sport = 443;
  server_spec.dport = 50000;
  server_spec.seq = 5000;
  server_spec.ack = client_isn + static_cast<std::uint32_t>(hello.size()) + 5u;
  server_spec.flags = 0x18;
  const std::vector<std::uint8_t> server_payload = {9, 9};
  server_spec.payload = server_payload;
  const auto server_packet = kestrel::pkt::build_tcp(server_spec);
  CHECK(server_packet.has_value());
  const auto server_view = kestrel::pkt::parse(*server_packet);
  CHECK(server_view.has_value());
  CHECK(harness.pipeline.on_packet(*server_view, 912, /*egress=*/false) ==
        kestrel::engine::Verdict::accept);
  const auto rewritten_server = harness.pipeline.take_replacement(912);
  CHECK(rewritten_server.has_value());
  const auto rewritten_server_view = kestrel::pkt::parse(*rewritten_server);
  CHECK(rewritten_server_view.has_value());
  const auto rewritten_server_tcp =
      kestrel::pkt::tcp_parse(rewritten_server_view->l4_bytes(),
                              rewritten_server_view->l3_len - rewritten_server_view->l4_offset);
  CHECK(rewritten_server_tcp.has_value());
  CHECK_EQ(rewritten_server_tcp->ack, client_isn + static_cast<std::uint32_t>(hello.size()));
  CHECK_EQ(rewritten_server_tcp->seq, 5000u);
  CHECK_EQ(harness.pipeline.stats().tlsrec_ack_rewrites, 1u);
}

TEST(pipeline_midsld_split_breaks_the_hostname) {
  const auto hello = kestrel::testutil::build_client_hello("www.youtube.com");
  const std::string text = R"CFG(
schema_version = 2

[strategy.tls]
l7 = "tls"
dports = [443]
do = "split(at=midsld)"
)CFG";
  const auto config = kestrel::cfg::parse_config(text, "midsld.toml");
  CHECK(config.has_value());
  FlowHarness harness(*config);
  CHECK(harness.feed(hello, 900) == kestrel::engine::Verdict::hold);
  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  for (const auto& emission : plans[0].emissions) {
    const auto view = kestrel::pkt::parse(emission.bytes);
    CHECK(view.has_value());
    const auto payload = view->payload();
    const std::string text(payload.begin(), payload.end());
    CHECK(text.find("www.youtube.com") == std::string::npos);
    CHECK(text.find("youtube.com") == std::string::npos);
  }
}

TEST(pipeline_endhost_split_breaks_the_last_hostname_byte) {
  const auto hello = kestrel::testutil::build_client_hello("www.youtube.com");
  const std::string text = R"CFG(
schema_version = 2

[strategy.tls]
l7 = "tls"
dports = [443]
do = "split(at=endhost-1)"
)CFG";
  const auto config = kestrel::cfg::parse_config(text, "endhost.toml");
  CHECK(config.has_value());
  FlowHarness harness(*config);
  CHECK(harness.feed(hello, 901) == kestrel::engine::Verdict::hold);
  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  for (const auto& emission : plans[0].emissions) {
    const auto view = kestrel::pkt::parse(emission.bytes);
    CHECK(view.has_value());
    const auto payload = view->payload();
    const std::string text(payload.begin(), payload.end());
    CHECK(text.find("www.youtube.com") == std::string::npos);
  }
}

TEST(pipeline_seqovl_decoy_overlaps_the_client_hello) {
  const auto hello = kestrel::testutil::build_client_hello("www.youtube.com");
  const std::string text = R"CFG(
schema_version = 2
fake_ttl = 8

[strategy.tls]
l7 = "tls"
dports = [443]
do = "split(at=midsld) -> split(at=endhost-1) -> seqovl(overlap=64)"
)CFG";
  const auto config = kestrel::cfg::parse_config(text, "seqovl.toml");
  CHECK(config.has_value());
  FlowHarness harness(*config);
  CHECK(harness.feed(hello, 902) == kestrel::engine::Verdict::hold);
  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK(plans[0].reason.find("seqovl=64") != std::string::npos);
  CHECK(plans[0].emissions.size() >= 2u);

  const auto decoy = kestrel::pkt::parse(plans[0].emissions[0].bytes);
  CHECK(decoy.has_value());
  CHECK(decoy->ttl < 64);  // dies on the path, never reaches the server
  const auto decoy_tcp =
      kestrel::pkt::tcp_parse(decoy->l4_bytes(), decoy->l3_len - decoy->l4_offset);
  CHECK(decoy_tcp.has_value());
  CHECK_EQ(decoy_tcp->seq, 1000u - 64u);
  CHECK_EQ(decoy->payload_len, 128u);  // prefix + overlap over the CH start

  // The real stream still covers the whole ClientHello exactly once.
  std::size_t total = 0;
  for (std::size_t i = 1; i < plans[0].emissions.size(); ++i) {
    const auto view = kestrel::pkt::parse(plans[0].emissions[i].bytes);
    CHECK(view.has_value());
    total += view->payload_len;
  }
  CHECK_EQ(total, hello.size());
}

TEST(pipeline_accept_strategy_is_not_a_plan_failure) {
  const std::string text = R"CFG(
schema_version = 2

[strategy.passthrough]
l7 = "any"
do = "accept"
)CFG";
  const auto config = kestrel::cfg::parse_config(text, "pass.toml");
  CHECK(config.has_value());
  FlowHarness harness(*config);
  const auto hello = kestrel::testutil::build_client_hello("www.youtube.com");
  CHECK(harness.feed(hello, 910) == kestrel::engine::Verdict::accept);
  const auto stats = harness.pipeline.stats();
  CHECK_EQ(stats.split_plans, 0u);
  CHECK_EQ(stats.plan_failures, 0u);
  const auto explanation = harness.pipeline.last_explanation();
  CHECK(explanation.has_value());
  CHECK(explanation->detail.find("accept") != std::string::npos);
}

TEST(pipeline_stream_plan_chunks_for_small_mtu) {
  const auto hello = kestrel::testutil::build_client_hello("www.youtube.com", 1500);
  CHECK(hello.size() > 1500);
  const std::string text = R"CFG(
schema_version = 2

[strategy.tls]
l7 = "tls"
dports = [443]
do = "split(at=midsld) -> disorder(at=midsld)"
)CFG";
  const auto config = kestrel::cfg::parse_config(text, "mtu.toml");
  CHECK(config.has_value());
  FlowHarness harness(*config);
  std::size_t offset = 0;
  std::uint32_t id = 800;
  while (offset < hello.size()) {
    const std::size_t len = std::min<std::size_t>(1240, hello.size() - offset);
    harness.feed(slice(hello, offset, len), id++);
    offset += len;
  }
  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK(plans[0].emissions.size() >= 2u);
  for (const auto& emission : plans[0].emissions) {
    const auto view = kestrel::pkt::parse(emission.bytes);
    CHECK(view.has_value());
    CHECK(view->payload_len <= 1200u);
  }
}

TEST(pipeline_multisplit_segments_matches_rawveil_discord) {
  // RawVeil best.conf discord_tls: multisplit, split_sni=midsld, segments=3,
  // split_reverse=1. Our engine must produce exactly three reversed segments.
  const auto hello = kestrel::testutil::build_client_hello("discord.com", 0);
  const std::string text = R"CFG(
schema_version = 2

[strategy.discord_tls]
l7 = "tls"
dports = [443]
do = "multisplit(at=midsld, repeats=3) -> disorder"
)CFG";
  const auto config = kestrel::cfg::parse_config(text, "ds3.toml");
  CHECK(config.has_value());
  FlowHarness harness(*config);
  CHECK(harness.feed(hello, 920) == kestrel::engine::Verdict::hold);
  const auto plans = harness.pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK_EQ(plans[0].emissions.size(), 3u);
  std::size_t total = 0;
  std::uint32_t previous_seq = 0;
  bool first = true;
  for (const auto& emission : plans[0].emissions) {
    const auto view = kestrel::pkt::parse(emission.bytes);
    CHECK(view.has_value());
    const auto tcp = kestrel::pkt::tcp_parse(view->l4_bytes(), view->l3_len - view->l4_offset);
    CHECK(tcp.has_value());
    if (!first) {
      CHECK(tcp->seq < previous_seq);  // split_reverse=1: tail goes first
    }
    previous_seq = tcp->seq;
    first = false;
    total += view->payload_len;
  }
  CHECK_EQ(total, hello.size());
}

TEST(pipeline_udp_morph_first_and_guard_rotation) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  config.strategies.clear();
  kestrel::cfg::BlobPool pool;
  pool.name = "voice";
  pool.blob_paths = {"a.bin", "b.bin"};
  pool.blobs = {std::vector<std::uint8_t>(1200, 0xAA), std::vector<std::uint8_t>(120, 0xBB)};
  pool.repeats_min = 2;
  pool.repeats_max = 2;
  pool.ttl_min = 6;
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
  morph.on_guard_rotate = true;
  morph.first = true;
  strategy.steps = {morph};
  config.strategies.push_back(strategy);
  config.voice_guard.enabled = true;
  config.voice_guard.silence_ms = 100;
  config.voice_guard.min_packets = 1;
  config.voice_guard.cooldown_ms = 0;
  config.voice_guard.max_rearms = 2;

  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  kestrel::engine::Pipeline pipeline(*compiled);
  const auto bytes = make_udp(50000, 32);
  const auto view = kestrel::pkt::parse(bytes);
  CHECK(view.has_value());

  CHECK(pipeline.on_packet(*view, 950, /*egress=*/true) == kestrel::engine::Verdict::hold);
  auto plans = pipeline.take_plans();
  CHECK_EQ(plans.size(), 1u);
  CHECK_EQ(plans[0].emissions.size(), 3u);  // 2 fakes + the real datagram
  CHECK(plans[0].reason.find("udp-morph pool=voice blob=0") != std::string::npos);
  const auto first_fake = kestrel::pkt::parse(plans[0].emissions[0].bytes);
  CHECK(first_fake.has_value());
  CHECK_EQ(first_fake->payload_len, 1200u);
  CHECK_EQ(pipeline.stats().fakes_armed, 2u);

  // Healthy flow: morph(first) stays silent.
  CHECK(pipeline.on_packet(*view, 951, /*egress=*/true) == kestrel::engine::Verdict::accept);
  CHECK(pipeline.take_plans().empty());

  // Silence re-arms the fakes and rotates to the next pool blob.
  std::this_thread::sleep_for(std::chrono::milliseconds(120));
  CHECK(pipeline.on_packet(*view, 952, /*egress=*/true) == kestrel::engine::Verdict::hold);
  auto rearmed = pipeline.take_plans();
  CHECK_EQ(rearmed.size(), 1u);
  CHECK(rearmed[0].reason.find("udp-morph pool=voice blob=1") != std::string::npos);
  const auto second_fake = kestrel::pkt::parse(rearmed[0].emissions[0].bytes);
  CHECK(second_fake.has_value());
  CHECK_EQ(second_fake->payload_len, 120u);
  CHECK_EQ(pipeline.stats().voice_rearms, 1u);
}
