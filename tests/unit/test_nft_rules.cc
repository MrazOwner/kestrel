#include <string>

#include "configs/cfg_defaults.h"
#include "configs/cfg_model.h"
#include "nfqueue/nft_rules.h"
#include "test_framework.h"

namespace {

kestrel::cfg::Config default_config() {
  return kestrel::cfg::make_default();
}

}  // namespace

TEST(nft_rules_default_contains_table_and_chains) {
  const std::string rules = kestrel::nfq::render_ruleset(default_config());
  CHECK(rules.find("destroy table inet kestrel") != std::string::npos);
  CHECK(rules.find("add table inet kestrel") != std::string::npos);
  CHECK(rules.find("hook postrouting priority 101") != std::string::npos);
  CHECK(rules.find("hook input priority raw") != std::string::npos);
}

TEST(nft_rules_exempts_marked_packets_first) {
  const std::string rules = kestrel::nfq::render_ruleset(default_config());
  const std::size_t mark_rule = rules.find("meta mark & 0x40000000 != 0 accept");
  const std::size_t queue_rule = rules.find("queue num 0 bypass");
  CHECK(mark_rule != std::string::npos);
  CHECK(queue_rule != std::string::npos);
  CHECK(mark_rule < queue_rule);
}

TEST(nft_rules_queues_strategy_ports) {
  const std::string rules = kestrel::nfq::render_ruleset(default_config());
  CHECK(rules.find("tcp dport { 443, 8443 } counter queue num 0 bypass") != std::string::npos);
}

TEST(nft_rules_includes_ingress_observations) {
  const std::string rules = kestrel::nfq::render_ruleset(default_config());
  CHECK(rules.find("tcp flags & (rst) != 0 counter queue num 1 bypass") != std::string::npos);
  CHECK(rules.find("icmp type destination-unreachable") != std::string::npos);
  CHECK(rules.find("icmp type time-exceeded") != std::string::npos);
  CHECK(rules.find("packet-too-big, time-exceeded") != std::string::npos);
  CHECK(rules.find("icmpv6 type { destination-unreachable, packet-too-big, time-exceeded }") !=
        std::string::npos);
}

TEST(nft_rules_honours_custom_table_and_queues) {
  kestrel::cfg::Config config = default_config();
  config.table = "kestrel_test";
  config.queues.out = 7;
  config.queues.in = 9;
  const std::string rules = kestrel::nfq::render_ruleset(config);
  CHECK(rules.find("inet kestrel_test") != std::string::npos);
  CHECK(rules.find("queue num 7 bypass") != std::string::npos);
  CHECK(rules.find("queue num 9 bypass") != std::string::npos);
}

TEST(nft_rules_empty_ports_means_all_tcp) {
  kestrel::cfg::Config config = default_config();
  config.strategies[0].dports.clear();
  const std::string rules = kestrel::nfq::render_ruleset(config);
  CHECK(rules.find("out meta l4proto tcp counter queue num 0 bypass") != std::string::npos);
}

TEST(nft_rules_deduplicates_ports) {
  kestrel::cfg::Config config = default_config();
  config.strategies.push_back(config.strategies.front());
  config.strategies.back().name = "second";
  const std::string rules = kestrel::nfq::render_ruleset(config);
  CHECK(rules.find("tcp dport { 443, 8443 } counter") != std::string::npos);
  CHECK(rules.find("443, 443") == std::string::npos);
}

TEST(nft_rules_destroy_is_idempotent_command) {
  CHECK_EQ(kestrel::nfq::render_destroy("kestrel"), std::string("destroy table inet kestrel\n"));
}

TEST(nft_rules_queue_udp_for_quic_strategies) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  kestrel::cfg::Strategy quic;
  quic.name = "quic";
  quic.l7 = kestrel::cfg::L7::quic;
  quic.dports = {443};
  kestrel::cfg::DportRange range;
  range.first = 50000;
  range.last = 65535;
  quic.dport_ranges = {range};
  quic.steps = {kestrel::cfg::Step{}};
  quic.steps[0].kind = kestrel::cfg::StepKind::quic_block;
  config.strategies.push_back(quic);
  const std::string rules = kestrel::nfq::render_ruleset(config);
  CHECK(rules.find("udp dport { 443, 50000-65535 }") != std::string::npos);
}

TEST(nft_rules_queues_inbound_udp_only_with_voice_guard) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  kestrel::cfg::Strategy voice;
  voice.name = "voice";
  voice.l7 = kestrel::cfg::L7::udp;
  voice.dports = {50000};
  kestrel::cfg::DportRange range;
  range.first = 19294;
  range.last = 19344;
  voice.dport_ranges = {range};
  kestrel::cfg::Step step;
  step.kind = kestrel::cfg::StepKind::udp_fake;
  step.first = true;
  step.pattern = "00112233";
  step.repeats = 2;
  voice.steps = {step};
  config.strategies.push_back(voice);

  const std::string without_guard = kestrel::nfq::render_ruleset(config);
  CHECK(without_guard.find("in udp sport") == std::string::npos);

  config.voice_guard.enabled = true;
  const std::string with_guard = kestrel::nfq::render_ruleset(config);
  CHECK(with_guard.find("in udp sport { 19294-19344, 50000 } counter queue num 1 bypass") !=
        std::string::npos);
}

TEST(nft_rules_queues_inbound_tcp_for_tlsrec) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  kestrel::cfg::Strategy rec;
  rec.name = "rec";
  rec.l7 = kestrel::cfg::L7::tls;
  rec.dports = {443};
  kestrel::cfg::Step step;
  step.kind = kestrel::cfg::StepKind::tlsrec;
  step.at = "sni";
  rec.steps = {step};
  config.strategies.push_back(rec);

  const std::string rules = kestrel::nfq::render_ruleset(config);
  CHECK(rules.find("add set inet kestrel tlsrec_flows4 { type ipv4_addr . inet_service;") !=
        std::string::npos);
  CHECK(rules.find("in_pre ip daddr . tcp dport @tlsrec_flows4 tcp sport { 443 } counter queue num "
                   "1 bypass") != std::string::npos);
  CHECK(rules.find("in_pre ip6 daddr . tcp dport @tlsrec_flows6 tcp sport { 443 }") !=
        std::string::npos);
}

TEST(nft_rules_queues_inbound_udp_for_morph_first) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  kestrel::cfg::BlobPool pool;
  pool.name = "voice";
  pool.blob_paths = {"a.bin"};
  pool.blobs = {std::vector<std::uint8_t>(10, 1)};
  config.blob_pools.push_back(pool);
  kestrel::cfg::Strategy voice;
  voice.name = "voice";
  voice.l7 = kestrel::cfg::L7::udp;
  voice.dports = {50000};
  kestrel::cfg::Step step;
  step.kind = kestrel::cfg::StepKind::udp_morph;
  step.pool = "voice";
  step.first = true;
  voice.steps = {step};
  config.strategies.push_back(voice);
  config.voice_guard.enabled = true;
  const std::string rules = kestrel::nfq::render_ruleset(config);
  CHECK(rules.find("in udp sport { 50000 } counter queue num 1 bypass") != std::string::npos);
}
