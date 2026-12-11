#include <string>

#include "configs/cfg_compile.h"
#include "configs/cfg_defaults.h"
#include "configs/cfg_dump.h"
#include "configs/cfg_layers.h"
#include "test_framework.h"

namespace {

kestrel::cfg::Config default_config() {
  return kestrel::cfg::make_default();
}

}  // namespace

TEST(cfg_default_compiles) {
  const auto compiled = kestrel::cfg::compile(default_config());
  CHECK(compiled.has_value());
  CHECK(compiled->hash != 0);
  CHECK_EQ(compiled->cfg.schema_version, kestrel::cfg::k_schema_version);
}

TEST(cfg_hash_is_stable) {
  const auto first = kestrel::cfg::compile(default_config());
  const auto second = kestrel::cfg::compile(default_config());
  CHECK(first.has_value());
  CHECK(second.has_value());
  CHECK_EQ(first->hash, second->hash);
}

TEST(cfg_hash_tracks_content) {
  const auto baseline = kestrel::cfg::compile(default_config());
  auto changed = default_config();
  changed.fake_ttl = 9;
  const auto modified = kestrel::cfg::compile(changed);
  CHECK(baseline.has_value());
  CHECK(modified.has_value());
  CHECK(baseline->hash != modified->hash);
}

TEST(cfg_rejects_bad_schema_version) {
  auto config = default_config();
  config.schema_version = 1;
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(!compiled.has_value());
  CHECK(compiled.error().message.find("schema_version") != std::string::npos);
}

TEST(cfg_rejects_bad_table_name) {
  auto config = default_config();
  config.table = "Kestrel Table";
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(!compiled.has_value());
  CHECK(compiled.error().message.find("table") != std::string::npos);
}

TEST(cfg_rejects_equal_queues) {
  auto config = default_config();
  config.queues.in = config.queues.out;
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(!compiled.has_value());
  CHECK(compiled.error().message.find("queue") != std::string::npos);
}

TEST(cfg_rejects_bad_ttl) {
  auto config = default_config();
  config.fake_ttl = 99;
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(!compiled.has_value());
  CHECK(compiled.error().message.find("fake_ttl") != std::string::npos);
}

TEST(cfg_rejects_duplicate_strategy_names) {
  auto config = default_config();
  config.strategies.push_back(config.strategies.front());
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(!compiled.has_value());
  CHECK(compiled.error().message.find("duplicate") != std::string::npos);
}

TEST(cfg_rejects_missing_split_position) {
  auto config = default_config();
  config.strategies[0].steps[0].at.clear();
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(!compiled.has_value());
  CHECK(compiled.error().message.find(".at") != std::string::npos);
}

TEST(cfg_rejects_terminal_step_not_last) {
  auto config = default_config();
  kestrel::cfg::Step accept;
  accept.kind = kestrel::cfg::StepKind::accept;
  config.strategies[0].steps.insert(config.strategies[0].steps.begin(), accept);
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(!compiled.has_value());
  CHECK(compiled.error().message.find("last step") != std::string::npos);
}

TEST(cfg_dump_text_is_canonical) {
  const auto config = default_config();
  const std::string text = kestrel::cfg::dump_text(config);
  CHECK(text.find("schema_version = 2") != std::string::npos);
  CHECK(text.find("[strategy.default]") != std::string::npos);
  CHECK(text.find("do = \"split(at=sni+0) -> fake(fool=ttl+badsum+badseq)\"") != std::string::npos);
}

TEST(cfg_dump_json_has_schema_version) {
  const std::string json = kestrel::cfg::dump_json(default_config());
  CHECK(json.find("\"schema_version\": 2") != std::string::npos);
  CHECK(json.find("\"strategies\"") != std::string::npos);
}

TEST(cfg_schema_json_mentions_fields) {
  const std::string schema = kestrel::cfg::schema_json();
  CHECK(schema.find("\"table\"") != std::string::npos);
  CHECK(schema.find(
            "\"split|disorder|ipfrag|tlsrec|oob|tamper|wssize|mss|quic-desync|fake|ttl|dup|seqovl|"
            "drop|accept|quic-block\"") != std::string::npos);
}

TEST(cfg_accepts_new_fake_layers) {
  auto config = default_config();
  kestrel::cfg::Step fake;
  fake.kind = kestrel::cfg::StepKind::fake;
  fake.fake_ttl = 0;
  fake.fool = {kestrel::cfg::Fooling::ipid, kestrel::cfg::Fooling::hopbyhop,
               kestrel::cfg::Fooling::hopbyhop2};
  config.strategies[0].steps = {fake};
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  const std::string dumped = kestrel::cfg::dump_text(compiled->cfg);
  CHECK(dumped.find("ipid") != std::string::npos);
  CHECK(dumped.find("hopbyhop2") != std::string::npos);
}

TEST(cfg_accepts_tlsrec_oob_and_new_fooling) {
  auto config = default_config();
  kestrel::cfg::Step tlsrec;
  tlsrec.kind = kestrel::cfg::StepKind::tlsrec;
  tlsrec.at = "sni";
  config.strategies[0].steps = {tlsrec};
  CHECK(kestrel::cfg::compile(config).has_value());
  config.strategies[0].steps[0].at.clear();
  const auto no_at = kestrel::cfg::compile(config);
  CHECK(!no_at.has_value());
  CHECK(no_at.error().message.find(".at") != std::string::npos);

  kestrel::cfg::Step oob;
  oob.kind = kestrel::cfg::StepKind::oob;
  oob.pattern = "41";
  config.strategies[0].steps = {oob};
  CHECK(kestrel::cfg::compile(config).has_value());
  config.strategies[0].steps[0].pattern = "zz";
  CHECK(!kestrel::cfg::compile(config).has_value());

  kestrel::cfg::Step fake;
  fake.kind = kestrel::cfg::StepKind::fake;
  fake.fool = {kestrel::cfg::Fooling::ts, kestrel::cfg::Fooling::datanoack,
               kestrel::cfg::Fooling::badack};
  config.strategies[0].steps = {fake};
  CHECK(kestrel::cfg::compile(config).has_value());
  const std::string dumped = kestrel::cfg::dump_text(config);
  CHECK(dumped.find("datanoack") != std::string::npos);
}

TEST(cfg_accepts_ipfrag_step_and_requires_position) {
  auto config = default_config();
  kestrel::cfg::Step ipfrag;
  ipfrag.kind = kestrel::cfg::StepKind::ipfrag;
  ipfrag.at = "sni+0";
  config.strategies[0].steps = {ipfrag};
  CHECK(kestrel::cfg::compile(config).has_value());

  config.strategies[0].steps[0].at.clear();
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(!compiled.has_value());
  CHECK(compiled.error().message.find(".at") != std::string::npos);
}

TEST(cfg_validates_seqovl_and_position_less_steps) {
  auto config = default_config();
  kestrel::cfg::Step seqovl;
  seqovl.kind = kestrel::cfg::StepKind::seqovl;
  seqovl.overlap = 0;
  config.strategies[0].steps = {seqovl};
  const auto missing_overlap = kestrel::cfg::compile(config);
  CHECK(!missing_overlap.has_value());
  CHECK(missing_overlap.error().message.find(".overlap") != std::string::npos);

  config.strategies[0].steps[0].overlap = 8;
  config.strategies[0].steps[0].pattern = "zz";
  const auto bad_pattern = kestrel::cfg::compile(config);
  CHECK(!bad_pattern.has_value());
  CHECK(bad_pattern.error().message.find(".pattern") != std::string::npos);

  config.strategies[0].steps[0].pattern = "00112233";
  CHECK(kestrel::cfg::compile(config).has_value());

  // `at` is meaningless for ttl/dup and must be rejected, not ignored.
  kestrel::cfg::Step ttl;
  ttl.kind = kestrel::cfg::StepKind::ttl;
  ttl.at = "sni";
  config.strategies[0].steps = {ttl};
  const auto at_on_ttl = kestrel::cfg::compile(config);
  CHECK(!at_on_ttl.has_value());
  CHECK(at_on_ttl.error().message.find(".at") != std::string::npos);

  kestrel::cfg::Step dup;
  dup.kind = kestrel::cfg::StepKind::dup;
  dup.repeats = 3;
  config.strategies[0].steps = {dup};
  CHECK(kestrel::cfg::compile(config).has_value());
}

TEST(cfg_cli_overrides_are_applied) {
  kestrel::cfg::CliOverrides overrides;
  overrides.table = "kestrel_test";
  overrides.fake_ttl = static_cast<std::uint8_t>(12);
  overrides.fail_open = false;

  const auto layered = kestrel::cfg::apply_cli(default_config(), overrides);
  CHECK_EQ(layered.config.table, std::string("kestrel_test"));
  CHECK_EQ(layered.config.fake_ttl, 12);
  CHECK(!layered.config.fail_open);

  bool table_from_cli = false;
  bool ttl_from_default = false;
  for (const auto& [field, source] : layered.sources) {
    if (field == "table" && source == "cli") {
      table_from_cli = true;
    }
    if (field == "queue_out" && source == "default") {
      ttl_from_default = true;
    }
  }
  CHECK(table_from_cli);
  CHECK(ttl_from_default);
}
