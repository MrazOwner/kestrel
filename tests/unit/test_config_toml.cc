#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

#include "configs/cfg_compile.h"
#include "configs/cfg_defaults.h"
#include "configs/cfg_do.h"
#include "configs/cfg_dump.h"
#include "configs/cfg_toml.h"
#include "test_framework.h"

namespace {

const std::string kConfig = R"CFG(
schema_version = 2
fake_ttl = 6

[lists]
main = ["example.com", "cdn.example.com", "10.0.0.0/8"]

[strategy.web]
lists = ["main"]
l7 = "tls"
dports = [443]
do = "split(at=sni) -> fake(ttl=4, fool=ttl+badsum)"
)CFG";

}  // namespace

TEST(config_toml_parses_v2_lists_and_do) {
  const auto parsed = kestrel::cfg::parse_config(kConfig, "test.toml");
  CHECK(parsed.has_value());
  CHECK_EQ(parsed->schema_version, 2u);
  CHECK_EQ(parsed->fake_ttl, 6);
  CHECK_EQ(parsed->lists.size(), 1u);
  CHECK_EQ(parsed->lists[0].name, std::string("main"));
  CHECK_EQ(parsed->lists[0].domains.size(), 2u);
  CHECK_EQ(parsed->lists[0].nets.size(), 1u);
  CHECK_EQ(parsed->strategies.size(), 1u);
  CHECK_EQ(parsed->strategies[0].name, std::string("web"));
  CHECK_EQ(parsed->strategies[0].steps.size(), 2u);
  CHECK(parsed->strategies[0].steps[0].kind == kestrel::cfg::StepKind::split);
  CHECK(parsed->strategies[0].steps[0].at == "sni");
  CHECK(parsed->strategies[0].steps[1].kind == kestrel::cfg::StepKind::fake);
  CHECK_EQ(parsed->strategies[0].steps[1].fake_ttl, 4);
  CHECK_EQ(parsed->strategies[0].steps[1].fool.size(), 2u);
}

TEST(config_toml_rejects_v1_with_migration_hint) {
  const auto parsed = kestrel::cfg::parse_config(
      "schema_version = 1\n[strategy.a]\ndo = \"split(sni)\"\n", "old.toml");
  CHECK(!parsed.has_value());
  CHECK(parsed.error().message.find("ADR-5") != std::string::npos);
}

TEST(config_toml_reports_unknown_keys_with_position) {
  const auto parsed = kestrel::cfg::parse_config("schema_version = 2\nbogus = 1\n", "bad.toml");
  CHECK(!parsed.has_value());
  CHECK(parsed.error().message.find("line 2") != std::string::npos);
  CHECK(parsed.error().message.find("bogus") != std::string::npos);
}

TEST(config_toml_reports_do_syntax_errors_with_column) {
  const auto parsed = kestrel::cfg::parse_config(
      "schema_version = 2\n[strategy.a]\ndo = \"fake(fool=badsm)\"\n", "dsl.toml");
  CHECK(!parsed.has_value());
  CHECK(parsed.error().message.find("line 3") != std::string::npos);
  CHECK(parsed.error().message.find("badsm") != std::string::npos);
}

TEST(config_toml_rejects_unknown_list_reference) {
  const auto parsed = kestrel::cfg::parse_config(
      "schema_version = 2\n[strategy.a]\nlists = [\"missing\"]\ndo = \"split(sni)\"\n",
      "refs.toml");
  CHECK(!parsed.has_value());
  CHECK(parsed.error().message.find("unknown list") != std::string::npos);
}

TEST(config_do_parses_and_serializes_round_trip) {
  kestrel::cfg::DoError error;
  const auto steps = kestrel::cfg::parse_do(
      "split(sni+1) -> fake(ttl=4, sni='google.com', fool=badsum+md5sig) -> seqovl(overlap=8)",
      error);
  CHECK(steps.has_value());
  CHECK_EQ(steps->size(), 3u);
  CHECK(steps->at(0).at == "sni+1");

  const std::string text = kestrel::cfg::serialize_do(*steps);
  kestrel::cfg::DoError second_error;
  const auto reparsed = kestrel::cfg::parse_do(text, second_error);
  CHECK(reparsed.has_value());
  CHECK_EQ(reparsed->size(), steps->size());
  CHECK(reparsed->at(1).sni == "google.com");
  CHECK_EQ(reparsed->at(2).overlap, 8);
}

TEST(config_dump_v2_round_trips_through_toml_parser) {
  const auto config = kestrel::cfg::make_default();
  const std::string text = kestrel::cfg::dump_text(config);
  const auto parsed = kestrel::cfg::parse_config(text, "dumped.toml");
  CHECK(parsed.has_value());
  CHECK_EQ(parsed->strategies.size(), config.strategies.size());
  CHECK_EQ(kestrel::cfg::dump_text(*parsed), text);
}

TEST(config_compiles_lists_into_matchers) {
  const auto parsed = kestrel::cfg::parse_config(kConfig, "test.toml");
  CHECK(parsed.has_value());
  const auto compiled = kestrel::cfg::compile(*parsed);
  CHECK(compiled.has_value());
  CHECK_EQ(compiled->strategies.size(), 1u);
  const auto& match = compiled->strategies[0];
  CHECK_EQ(match.domains.size(), 2u);
  CHECK_EQ(match.nets.size(), 1u);
  CHECK_EQ(match.nets[0].prefix, 8);
  CHECK(kestrel::cfg::domain_matches(match.domains, "cdn.example.com"));
  CHECK(kestrel::cfg::domain_matches(match.domains, "www.cdn.example.com"));
  CHECK(!kestrel::cfg::domain_matches(match.domains, "evil-example.com"));
}

TEST(config_compiles_list_files_and_detects_nets) {
  const std::string fixture = "tests/fixtures/config/basic.toml";
  const auto config = kestrel::cfg::load_config_file(fixture);
  if (!config.has_value()) {
    std::fprintf(stderr, "fixture load failed: %s\n", config.error().message.c_str());
  }
  CHECK(config.has_value());
  CHECK_EQ(config->lists.size(), 3u);
  bool youtube_found = false;
  bool extra_found = false;
  for (const kestrel::cfg::ListDef& list : config->lists) {
    if (list.name == "youtube") {
      youtube_found = list.domains.size() == 3;
    }
    if (list.name == "extra") {
      extra_found = list.domains.size() == 3;  // file: yt3, i.ytimg, googlevideo
    }
  }
  CHECK(youtube_found);
  CHECK(extra_found);
}

TEST(config_toml_accepts_quic_udp_and_dport_ranges) {
  const std::string text = R"CFG(
schema_version = 2

[lists]
goog = ["142.250.0.0/15"]

[strategy.quic]
l7 = "quic"
dports = ["50000-65535", 8443]
lists = ["goog"]
do = "quic-block"

[strategy.tamper]
l7 = "udp"
dports = [9999]
do = "tamper(abs:8)"
)CFG";
  const auto parsed = kestrel::cfg::parse_config(text, "quic.toml");
  CHECK(parsed.has_value());
  CHECK_EQ(parsed->strategies.size(), 2u);
  CHECK(parsed->strategies[0].l7 == kestrel::cfg::L7::quic);
  CHECK_EQ(parsed->strategies[0].dports.size(), 1u);
  CHECK_EQ(parsed->strategies[0].dport_ranges.size(), 1u);
  CHECK_EQ(parsed->strategies[0].dport_ranges[0].first, 50000);
  CHECK_EQ(parsed->strategies[0].dport_ranges[0].last, 65535);
  CHECK(parsed->strategies[1].l7 == kestrel::cfg::L7::udp);

  const auto compiled = kestrel::cfg::compile(*parsed);
  CHECK(compiled.has_value());
}

TEST(config_toml_rejects_bad_dport_range) {
  const auto parsed = kestrel::cfg::parse_config(
      "schema_version = 2\n[strategy.a]\ndports = [\"60000-50000\"]\ndo = \"split(sni)\"\n",
      "bad.toml");
  CHECK(!parsed.has_value());
  CHECK(parsed.error().message.find("dport range") != std::string::npos);
}

TEST(config_toml_parses_voice_guard_and_udp_first) {
  const std::string text = R"CFG(
schema_version = 2
voice_guard = true
voice_guard_silence_ms = 900
voice_guard_min_packets = 4
voice_guard_cooldown_ms = 2500
voice_guard_max_rearms = 2

[strategy.voice]
l7 = "udp"
dports = [50000]
do = "udp-fake(pattern=00112233, repeats=2, first)"
)CFG";
  const auto parsed = kestrel::cfg::parse_config(text, "voice.toml");
  CHECK(parsed.has_value());
  CHECK(parsed->voice_guard.enabled);
  CHECK_EQ(parsed->voice_guard.silence_ms, 900u);
  CHECK_EQ(parsed->voice_guard.min_packets, 4u);
  CHECK_EQ(parsed->voice_guard.cooldown_ms, 2500u);
  CHECK_EQ(parsed->voice_guard.max_rearms, 2u);
  CHECK_EQ(parsed->strategies[0].steps.size(), 1u);
  CHECK(parsed->strategies[0].steps[0].first);
  const auto compiled = kestrel::cfg::compile(*parsed);
  CHECK(compiled.has_value());
}

TEST(config_toml_rejects_voice_guard_bad_ranges) {
  const auto bad_silence = kestrel::cfg::parse_config(
      "schema_version = 2\nvoice_guard_silence_ms = 50\n[strategy.a]\ndo = \"accept\"\n",
      "bad.toml");
  CHECK(!bad_silence.has_value());
  CHECK(bad_silence.error().message.find("voice_guard_silence_ms") != std::string::npos);

  const auto bad_first = kestrel::cfg::parse_config(
      "schema_version = 2\n[strategy.a]\ndo = \"split(sni) -> fake(first)\"\n", "bad-first.toml");
  CHECK(bad_first.has_value());
  CHECK(!kestrel::cfg::compile(*bad_first).has_value());
}

TEST(config_toml_parses_blob_pool_and_udp_morph) {
  const std::string text = R"CFG(
schema_version = 2
voice_guard = true

[blob_pool.voice]
blobs = ["examples/blobs/active_discord.bin", "examples/blobs/stun2.bin"]
weights = [5, 3]
repeats = [4, 8]
udplen = [1180, 1320]
ttl = [5, 8]

[strategy.voice]
l7 = "udp"
dports = [50000]
do = "udp-morph(pool=voice, mode=weighted, on_guard=rotate, first)"
)CFG";
  const auto parsed = kestrel::cfg::parse_config(text, "morph.toml");
  CHECK(parsed.has_value());
  CHECK_EQ(parsed->blob_pools.size(), 1u);
  CHECK_EQ(parsed->blob_pools[0].blobs.size(), 2u);
  CHECK_EQ(parsed->blob_pools[0].weights.size(), 2u);
  CHECK_EQ(parsed->blob_pools[0].repeats_min, 4u);
  CHECK_EQ(parsed->blob_pools[0].repeats_max, 8u);
  CHECK_EQ(parsed->blob_pools[0].udp_len_min, 1180u);
  CHECK_EQ(parsed->blob_pools[0].ttl_max, 8u);
  const auto& step = parsed->strategies[0].steps[0];
  CHECK(step.kind == kestrel::cfg::StepKind::udp_morph);
  CHECK_EQ(step.pool, std::string("voice"));
  CHECK(step.morph_mode == kestrel::cfg::UdpMorphMode::weighted);
  CHECK(step.on_guard_rotate);
  CHECK(step.first);
  CHECK(kestrel::cfg::compile(*parsed).has_value());
}

TEST(config_toml_rejects_bad_udp_morph_pool) {
  const auto missing = kestrel::cfg::parse_config(
      "schema_version = 2\n[strategy.voice]\nl7=\"udp\"\ndports=[50000]\n"
      "do=\"udp-morph(pool=missing)\"\n",
      "morph.toml");
  CHECK(missing.has_value());
  CHECK(!kestrel::cfg::compile(*missing).has_value());

  const auto bad_mode = kestrel::cfg::parse_config(
      "schema_version = 2\n[strategy.voice]\nl7=\"udp\"\ndports=[50000]\n"
      "do=\"udp-morph(mode=bogus)\"\n",
      "morph.toml");
  CHECK(!bad_mode.has_value());
}

TEST(config_toml_parses_inline_blob_pool) {
  const std::string text = R"CFG(
schema_version = 2

[blob_pool.inline]
blobs_hex = ["00112233", "aabbcc"]
weights = [1, 2]
repeats = [2, 3]
ttl = [5, 7]

[strategy.voice]
l7 = "udp"
dports = [50000]
do = "udp-morph(pool=inline, mode=weighted, first)"
)CFG";
  const auto parsed = kestrel::cfg::parse_config(text, "inline-pool.toml");
  CHECK(parsed.has_value());
  CHECK_EQ(parsed->blob_pools.size(), 1u);
  CHECK(parsed->blob_pools[0].inline_blobs);
  CHECK_EQ(parsed->blob_pools[0].blobs.size(), 2u);
  CHECK_EQ(parsed->blob_pools[0].blobs[0].size(), 4u);
  CHECK_EQ(parsed->blob_pools[0].blobs[1].size(), 3u);
  CHECK(kestrel::cfg::compile(*parsed).has_value());
}

TEST(config_toml_parses_morph_pulse_and_mutate) {
  const std::string text = R"CFG(
schema_version = 2

[blob_pool.voice]
blobs_hex = ["00112233445566778899aabbccddeeff"]
mutate = "8:4, 12:2"
repeats = [2, 2]
ttl = [5, 6]

[strategy.voice]
l7 = "udp"
dports = [50000]
do = "udp-morph(pool=voice, mode=sequence, pulse=10s, pulse_count=3, first)"
)CFG";
  const auto parsed = kestrel::cfg::parse_config(text, "pulse.toml");
  CHECK(parsed.has_value());
  CHECK_EQ(parsed->blob_pools[0].mutate.size(), 2u);
  CHECK_EQ(parsed->blob_pools[0].mutate[0].first, 8u);
  CHECK_EQ(parsed->blob_pools[0].mutate[0].second, 4u);
  const auto& step = parsed->strategies[0].steps[0];
  CHECK_EQ(step.pulse_ms, 10'000u);
  CHECK_EQ(step.pulse_count, 3u);
  CHECK(kestrel::cfg::compile(*parsed).has_value());

  const auto rejects = kestrel::cfg::parse_config(
      "schema_version = 2\n[strategy.v]\nl7=\"udp\"\ndports=[50000]\n"
      "do=\"udp-morph(pool=x, pulse=10s)\"\n",
      "badpulse.toml");
  CHECK(!rejects.has_value() || !kestrel::cfg::compile(*rejects).has_value());
}

TEST(config_toml_parses_auto_ttl) {
  const std::string text = R"CFG(
schema_version = 2

[blob_pool.voice]
blobs_hex = ["00112233"]
repeats = [2, 2]
ttl = [4, 6]

[strategy.voice]
l7 = "udp"
dports = [50000]
do = "udp-morph(pool=voice, first, auto_ttl, auto_ttl_max=8)"
)CFG";
  const auto parsed = kestrel::cfg::parse_config(text, "auto-ttl.toml");
  CHECK(parsed.has_value());
  const auto& step = parsed->strategies[0].steps[0];
  CHECK(step.auto_ttl);
  CHECK_EQ(step.auto_ttl_max, 8u);
  CHECK(kestrel::cfg::compile(*parsed).has_value());

  const std::string roundtrip = kestrel::cfg::serialize_do(parsed->strategies[0].steps);
  CHECK(roundtrip.find("auto_ttl") != std::string::npos);
  CHECK(roundtrip.find("auto_ttl_max=8") != std::string::npos);
}
