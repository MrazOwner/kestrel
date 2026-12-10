#include <cstdint>
#include <optional>
#include <vector>

#include "configs/cfg_model.h"
#include "engine/engine_plan.h"
#include "engine/engine_steps.h"
#include "packets/pkt.h"
#include "packets/pkt_build.h"
#include "packets/pkt_tcp.h"
#include "test_framework.h"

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
