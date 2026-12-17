#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <thread>
#include <vector>

#include "configs/cfg_compile.h"
#include "configs/cfg_defaults.h"
#include "configs/cfg_model.h"
#include "engine/engine_pipeline.h"
#include "engine/engine_plan.h"
#include "engine/engine_steps.h"
#include "l7/l7_tls_rec.h"
#include "packets/pkt.h"
#include "packets/pkt_build.h"
#include "packets/pkt_tcp.h"
#include "test_framework.h"
#include "tls_test_util.h"

namespace {

kestrel::pkt::BuildSpec step_spec(std::size_t payload_size) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.sport = 50000;
  spec.dport = 443;
  spec.seq = 1000;
  spec.ack = 2000;
  spec.flags = 0x18;
  spec.ttl = 64;
  (void)payload_size;
  return spec;
}

kestrel::cfg::Step step(kestrel::cfg::StepKind kind) {
  kestrel::cfg::Step value;
  value.kind = kind;
  return value;
}

}  // namespace

TEST(engine_steps_ttl_rewrites_hop_limit) {
  auto spec = step_spec(0);
  const std::vector<std::uint8_t> payload = {1, 2, 3, 4};
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  auto ttl_step = step(kestrel::cfg::StepKind::ttl);
  ttl_step.fake_ttl = 5;
  kestrel::engine::PendingPlan plan;
  CHECK(kestrel::engine::build_plan({ttl_step}, *view, std::nullopt, 8, plan));
  CHECK_EQ(plan.emissions.size(), 1u);
  const auto rewritten = kestrel::pkt::parse(plan.emissions[0].bytes);
  CHECK(rewritten.has_value());
  CHECK_EQ(rewritten->ttl, 5);
  CHECK(plan.reason.find("ttl=5") != std::string::npos);
}

TEST(engine_steps_ttl_inherits_the_global_default) {
  auto spec = step_spec(0);
  const std::vector<std::uint8_t> payload = {1, 2, 3, 4};
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  auto ttl_step = step(kestrel::cfg::StepKind::ttl);
  ttl_step.fake_ttl = 0;  // inherit
  kestrel::engine::PendingPlan plan;
  CHECK(kestrel::engine::build_plan({ttl_step}, *view, std::nullopt, 12, plan));
  const auto rewritten = kestrel::pkt::parse(plan.emissions[0].bytes);
  CHECK(rewritten.has_value());
  CHECK_EQ(rewritten->ttl, 12);
}

TEST(engine_steps_dup_sends_low_ttl_copies_first) {
  auto spec = step_spec(0);
  const std::vector<std::uint8_t> payload = {9, 8, 7};
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  auto dup_step = step(kestrel::cfg::StepKind::dup);
  dup_step.repeats = 3;
  kestrel::engine::PendingPlan plan;
  CHECK(kestrel::engine::build_plan({dup_step}, *view, std::nullopt, 8, plan));
  CHECK_EQ(plan.emissions.size(), 3u);
  for (std::size_t i = 0; i + 1 < plan.emissions.size(); ++i) {
    const auto copy = kestrel::pkt::parse(plan.emissions[i].bytes);
    CHECK(copy.has_value());
    CHECK_EQ(copy->ttl, 1);
  }
  const auto last = kestrel::pkt::parse(plan.emissions.back().bytes);
  CHECK(last.has_value());
  CHECK_EQ(last->ttl, 64);
}

TEST(engine_steps_seqovl_prefixes_the_payload) {
  auto spec = step_spec(0);
  const std::vector<std::uint8_t> payload = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  auto seqovl_step = step(kestrel::cfg::StepKind::seqovl);
  seqovl_step.overlap = 4;
  seqovl_step.pattern = "01020304";
  kestrel::engine::PendingPlan plan;
  CHECK(kestrel::engine::build_plan({seqovl_step}, *view, std::nullopt, 8, plan));
  CHECK_EQ(plan.emissions.size(), 2u);

  const auto prefix = kestrel::pkt::parse(plan.emissions[0].bytes);
  CHECK(prefix.has_value());
  const auto prefix_tcp =
      kestrel::pkt::tcp_parse(prefix->l4_bytes(), prefix->l3_len - prefix->l4_offset);
  CHECK(prefix_tcp.has_value());
  CHECK_EQ(prefix_tcp->seq, 1000u - 4u);
  CHECK_EQ(prefix->payload_len, 4u);
  CHECK_EQ(prefix->payload()[0], 1);
  CHECK_EQ(prefix->payload()[3], 4);

  const auto real = kestrel::pkt::parse(plan.emissions[1].bytes);
  CHECK(real.has_value());
  const auto real_tcp = kestrel::pkt::tcp_parse(real->l4_bytes(), real->l3_len - real->l4_offset);
  CHECK(real_tcp.has_value());
  CHECK_EQ(real_tcp->seq, 1000u);
  CHECK_EQ(real->payload_len, payload.size());
  CHECK(plan.reason.find("seqovl=4") != std::string::npos);
}

TEST(engine_steps_tlsrec_builds_a_record_split_stream) {
  const auto record = kestrel::testutil::build_client_hello("tlsrec.example");
  auto spec = step_spec(0);
  spec.payload = record;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  auto tlsrec_step = step(kestrel::cfg::StepKind::tlsrec);
  tlsrec_step.at = "abs:60";
  kestrel::engine::PendingPlan plan;
  CHECK(kestrel::engine::build_stream_plan({tlsrec_step}, *view, record, std::nullopt,
                                           std::string_view("tlsrec.example").size(), 8, plan,
                                           "tlsrec.example"));
  CHECK_EQ(plan.seq_delta, 5u);
  CHECK(plan.reason.find("tlsrec@60") != std::string::npos);
  const auto split = kestrel::l7::split_tls_record(record, 60);
  CHECK(split.has_value());
  std::vector<std::uint8_t> wire;
  for (const auto& emission : plan.emissions) {
    const auto parsed = kestrel::pkt::parse(emission.bytes);
    CHECK(parsed.has_value());
    const auto payload = parsed->payload();
    wire.insert(wire.end(), payload.begin(), payload.end());
  }
  std::vector<std::uint8_t> expected = split->first;
  expected.insert(expected.end(), split->second.begin(), split->second.end());
  CHECK(wire == expected);
  CHECK_EQ(wire.size(), record.size() + 5);
}

TEST(engine_steps_oob_emits_urgent_out_of_window_byte) {
  auto spec = step_spec(0);
  const std::vector<std::uint8_t> payload = {0x16, 0x03, 0x01, 0x00, 0x10};
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  auto oob_step = step(kestrel::cfg::StepKind::oob);
  oob_step.pattern = "41";
  kestrel::engine::PendingPlan plan;
  CHECK(kestrel::engine::build_plan({oob_step}, *view, std::nullopt, 8, plan));
  CHECK_EQ(plan.emissions.size(), 2u);

  const auto urgent = kestrel::pkt::parse(plan.emissions[0].bytes);
  CHECK(urgent.has_value());
  const auto urgent_tcp =
      kestrel::pkt::tcp_parse(urgent->l4_bytes(), urgent->l3_len - urgent->l4_offset);
  CHECK(urgent_tcp.has_value());
  CHECK_EQ(urgent_tcp->seq, 999u);
  CHECK_EQ(urgent->payload_len, 1u);
  CHECK(kestrel::pkt::has_flag(urgent_tcp->flags, kestrel::pkt::TcpFlag::urg));
  CHECK_EQ(urgent->payload()[0], static_cast<std::uint8_t>(0x41));

  const auto real = kestrel::pkt::parse(plan.emissions[1].bytes);
  CHECK(real.has_value());
  CHECK_EQ(real->payload_len, payload.size());
  CHECK(plan.reason.find("oob") != std::string::npos);
}

TEST(engine_steps_wssize_rewrites_the_window) {
  auto spec = step_spec(0);
  const std::vector<std::uint8_t> payload = {1, 2, 3};
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  auto wssize_step = step(kestrel::cfg::StepKind::wssize);
  wssize_step.window = 2048;
  kestrel::engine::PendingPlan plan;
  CHECK(kestrel::engine::build_plan({wssize_step}, *view, std::nullopt, 8, plan));
  CHECK_EQ(plan.emissions.size(), 1u);
  const auto rewritten = kestrel::pkt::parse(plan.emissions[0].bytes);
  CHECK(rewritten.has_value());
  const auto tcp =
      kestrel::pkt::tcp_parse(rewritten->l4_bytes(), rewritten->l3_len - rewritten->l4_offset);
  CHECK(tcp.has_value());
  CHECK_EQ(tcp->window, 2048);
}

TEST(engine_steps_mss_rewrites_syn_option) {
  auto spec = step_spec(0);
  spec.flags = 0x02;  // SYN
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  auto mss_step = step(kestrel::cfg::StepKind::mss);
  mss_step.mss = 1360;
  kestrel::engine::PendingPlan plan;
  CHECK(kestrel::engine::build_plan({mss_step}, *view, std::nullopt, 8, plan));
  CHECK_EQ(plan.emissions.size(), 1u);
  const auto rewritten = kestrel::pkt::parse(plan.emissions[0].bytes);
  CHECK(rewritten.has_value());
  const auto tcp =
      kestrel::pkt::tcp_parse(rewritten->l4_bytes(), rewritten->l3_len - rewritten->l4_offset);
  CHECK(tcp.has_value());
  CHECK(tcp->has_mss);
  CHECK_EQ(tcp->mss, 1360);
}

namespace {

std::vector<std::uint8_t> quic_initial(std::size_t payload_bytes) {
  std::vector<std::uint8_t> datagram;
  datagram.push_back(0xC0);
  datagram.insert(datagram.end(), {0, 0, 0, 1});
  datagram.push_back(8);
  datagram.insert(datagram.end(), {1, 2, 3, 4, 5, 6, 7, 8});
  datagram.push_back(0);
  datagram.push_back(0);
  const std::size_t length = 1 + payload_bytes;
  datagram.push_back(static_cast<std::uint8_t>(0x40u | ((length >> 8u) & 0x3Fu)));
  datagram.push_back(static_cast<std::uint8_t>(length & 0xFFu));
  datagram.push_back(0x01);
  datagram.insert(datagram.end(), payload_bytes, 0xAB);
  return datagram;
}

}  // namespace

TEST(engine_steps_quic_desync_emits_fakes_and_fragments) {
  const auto initial = quic_initial(1200);
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.sport = 50000;
  spec.dport = 8443;
  spec.payload = initial;
  const auto packet = kestrel::pkt::build_udp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  kestrel::cfg::Step step;
  step.kind = kestrel::cfg::StepKind::quic_desync;
  step.repeats = 2;
  step.at = "abs:16";
  kestrel::engine::PendingPlan plan;
  CHECK(kestrel::engine::build_plan({step}, *view, std::nullopt, 8, plan));
  CHECK_EQ(plan.emissions.size(), 4u);  // 2 fake datagrams + 2 IP fragments
  CHECK(plan.reason.find("quic-desync") != std::string::npos);
  CHECK(plan.reason.find("ipfrag@16") != std::string::npos);

  // Fake datagrams preserve the QUIC header but carry a broken UDP checksum.
  const auto fake = kestrel::pkt::parse(plan.emissions[0].bytes);
  CHECK(fake.has_value());
  CHECK(fake->payload().size() > 1200);
  CHECK_EQ(fake->payload()[0], static_cast<std::uint8_t>(0xC0));
  CHECK(fake->ttl != 64);

  // The two fragments reassemble to the original UDP datagram.
  std::vector<std::uint8_t> reassembled(plan.emissions[2].bytes.begin() + 20,
                                        plan.emissions[2].bytes.end());
  reassembled.insert(reassembled.end(), plan.emissions[3].bytes.begin() + 20,
                     plan.emissions[3].bytes.end());
  std::vector<std::uint8_t> original(packet->begin() + 20, packet->end());
  CHECK(reassembled == original);
}

TEST(engine_steps_udp_fake_emits_decoys_then_real) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.sport = 50001;
  spec.dport = 50002;
  const std::vector<std::uint8_t> real = {0x00, 0x01, 0x00, 0x08, 0x21, 0x12, 0xA4, 0x42};
  spec.payload = real;
  const auto packet = kestrel::pkt::build_udp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  kestrel::cfg::Step step;
  step.kind = kestrel::cfg::StepKind::udp_fake;
  step.repeats = 3;
  step.pattern = "deadbeef";
  kestrel::engine::PendingPlan plan;
  CHECK(kestrel::engine::build_plan({step}, *view, std::nullopt, 8, plan));
  CHECK_EQ(plan.emissions.size(), 4u);  // 3 decoys + the real datagram
  CHECK_EQ(plan.fakes, 3u);
  const auto decoy = kestrel::pkt::parse(plan.emissions[0].bytes);
  CHECK(decoy.has_value());
  CHECK(decoy->ttl < 64);            // dies on the path
  CHECK_EQ(decoy->payload_len, 4u);  // pattern bytes
  CHECK_EQ(decoy->payload()[0], 0xde);
  const auto last = kestrel::pkt::parse(plan.emissions[3].bytes);
  CHECK(last.has_value());
  CHECK_EQ(last->payload_len, real.size());
  CHECK(std::equal(real.begin(), real.end(), last->payload().begin()));
}

TEST(engine_steps_udp_morph_selects_pool_and_ranges) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  kestrel::cfg::BlobPool pool;
  pool.name = "voice";
  pool.blob_paths = {"a.bin", "b.bin"};
  pool.blobs = {std::vector<std::uint8_t>(100, 0x41), std::vector<std::uint8_t>(200, 0x42)};
  pool.repeats_min = 2;
  pool.repeats_max = 4;
  pool.udp_len_min = 150;
  pool.udp_len_max = 160;
  pool.ttl_min = 5;
  pool.ttl_max = 8;
  config.blob_pools.push_back(pool);

  auto morph = step(kestrel::cfg::StepKind::udp_morph);
  morph.pool = "voice";
  morph.morph_mode = kestrel::cfg::UdpMorphMode::sequence;
  morph.on_guard_rotate = true;
  morph.first = true;
  std::uint32_t cursor = 0;

  const auto first = kestrel::engine::resolve_udp_morph({morph}, config, cursor, false);
  CHECK_EQ(first.steps.size(), 1u);
  CHECK(first.steps[0].kind == kestrel::cfg::StepKind::udp_fake);
  CHECK_EQ(first.steps[0].blob_data.size(), 100u);
  CHECK(first.steps[0].repeats >= 2 && first.steps[0].repeats <= 4);
  CHECK(first.steps[0].udp_len >= 150 && first.steps[0].udp_len <= 160);
  CHECK(first.steps[0].fake_ttl >= 5 && first.steps[0].fake_ttl <= 8);
  CHECK(first.steps[0].first);
  CHECK_EQ(cursor, 1u);
  CHECK(first.description.find("pool=voice blob=0") != std::string::npos);

  const auto second = kestrel::engine::resolve_udp_morph({morph}, config, cursor, false);
  CHECK_EQ(second.steps[0].blob_data.size(), 200u);
  CHECK(second.description.find("pool=voice blob=1") != std::string::npos);
  CHECK_EQ(cursor, 0u);

  // A guard rearm forces the next pool entry even for a random/weighted mode.
  morph.morph_mode = kestrel::cfg::UdpMorphMode::random;
  cursor = 0;
  const auto rotated = kestrel::engine::resolve_udp_morph({morph}, config, cursor, true);
  CHECK(rotated.description.find("pool=voice blob=0") != std::string::npos);
  CHECK_EQ(cursor, 1u);
}

TEST(engine_steps_udp_morph_weighted_and_random_bounds) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  kestrel::cfg::BlobPool pool;
  pool.name = "voice";
  pool.blob_paths = {"a.bin", "b.bin"};
  pool.blobs = {std::vector<std::uint8_t>(100, 0x41), std::vector<std::uint8_t>(200, 0x42)};
  pool.weights = {0, 1};
  pool.repeats_min = 2;
  pool.repeats_max = 2;
  config.blob_pools.push_back(pool);
  auto morph = step(kestrel::cfg::StepKind::udp_morph);
  morph.pool = "voice";
  morph.morph_mode = kestrel::cfg::UdpMorphMode::weighted;
  std::uint32_t cursor = 0;
  for (int i = 0; i < 8; ++i) {
    const auto selected = kestrel::engine::resolve_udp_morph({morph}, config, cursor, false);
    CHECK_EQ(selected.steps[0].blob_data.size(), 200u);
  }
  morph.morph_mode = kestrel::cfg::UdpMorphMode::random;
  pool.repeats_min = 3;
  pool.repeats_max = 5;
  config.blob_pools[0] = pool;
  for (int i = 0; i < 16; ++i) {
    const auto selected = kestrel::engine::resolve_udp_morph({morph}, config, cursor, false);
    CHECK(selected.steps[0].repeats >= 3 && selected.steps[0].repeats <= 5);
    CHECK(selected.steps[0].blob_data.size() == 100u || selected.steps[0].blob_data.size() == 200u);
  }
}

TEST(engine_steps_udp_fake_mutates_each_copy) {
  auto spec = step_spec(0);
  spec.dport = 50000;
  spec.payload = std::vector<std::uint8_t>{1, 2, 3};
  const auto packet = kestrel::pkt::build_tcp(spec);
  (void)packet;
  const auto udp_packet = kestrel::pkt::build_udp(spec);
  CHECK(udp_packet.has_value());
  const auto view = kestrel::pkt::parse(*udp_packet);
  CHECK(view.has_value());

  auto fake = step(kestrel::cfg::StepKind::udp_fake);
  fake.blob_data = std::vector<std::uint8_t>(32, 0x11);
  fake.repeats = 4;
  fake.fake_ttl = 6;
  fake.mutate_ranges = {{8, 4}};
  kestrel::engine::PendingPlan plan;
  CHECK(kestrel::engine::build_plan({fake}, *view, std::nullopt, 8, plan));
  CHECK_EQ(plan.emissions.size(), 5u);
  std::vector<std::uint32_t> values;
  for (std::size_t i = 0; i < 4; ++i) {
    const auto emission = kestrel::pkt::parse(plan.emissions[i].bytes);
    CHECK(emission.has_value());
    const auto payload = emission->payload();
    CHECK_EQ(payload[0], 0x11u);
    CHECK_EQ(payload[7], 0x11u);
    CHECK_EQ(payload[12], 0x11u);
    values.push_back((static_cast<std::uint32_t>(payload[8]) << 24) |
                     (static_cast<std::uint32_t>(payload[9]) << 16) |
                     (static_cast<std::uint32_t>(payload[10]) << 8) | payload[11]);
  }
  std::sort(values.begin(), values.end());
  std::size_t distinct = 0;
  for (std::size_t i = 0; i < values.size(); ++i) {
    if (i == 0 || values[i] != values[i - 1]) {
      ++distinct;
    }
  }
  CHECK(distinct >= 2u);
}

TEST(pipeline_udp_morph_pulse_rearms_without_guard) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  config.strategies.clear();
  kestrel::cfg::BlobPool pool;
  pool.name = "voice";
  pool.blob_paths = {"a.bin", "b.bin"};
  pool.blobs = {std::vector<std::uint8_t>(100, 0xAA), std::vector<std::uint8_t>(120, 0xBB)};
  pool.weights = {1, 1};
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
  morph.first = true;
  morph.pulse_ms = 100;
  morph.pulse_count = 2;
  strategy.steps = {morph};
  config.strategies.push_back(strategy);

  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  kestrel::engine::Pipeline pipeline(*compiled);
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.sport = 50000;
  spec.dport = 50000;
  spec.payload = std::vector<std::uint8_t>(32, 0x42);
  const auto bytes = kestrel::pkt::build_udp(spec);
  CHECK(bytes.has_value());
  const auto view = kestrel::pkt::parse(*bytes);
  CHECK(view.has_value());

  CHECK(pipeline.on_packet(*view, 970, /*egress=*/true) == kestrel::engine::Verdict::hold);
  CHECK(pipeline.take_plans().size() == 1u);
  CHECK(pipeline.on_packet(*view, 971, /*egress=*/true) == kestrel::engine::Verdict::accept);

  std::this_thread::sleep_for(std::chrono::milliseconds(120));
  CHECK(pipeline.on_packet(*view, 972, /*egress=*/true) == kestrel::engine::Verdict::hold);
  auto first_pulse = pipeline.take_plans();
  CHECK_EQ(first_pulse.size(), 1u);
  CHECK(first_pulse[0].reason.find("pulse") != std::string::npos);
  CHECK(first_pulse[0].reason.find("repeats=2") != std::string::npos);
  CHECK_EQ(first_pulse[0].emissions.size(), 3u);  // 2 fakes + the real datagram
  CHECK_EQ(pipeline.stats().morph_pulses, 1u);

  // pulse_count=2 means one pulse burst of two fake copies, then quiet again.
  CHECK(pipeline.on_packet(*view, 973, /*egress=*/true) == kestrel::engine::Verdict::accept);
  CHECK_EQ(pipeline.stats().morph_pulses, 1u);
}
