#include <string>
#include <vector>

#include "configs/cfg_compile.h"
#include "configs/cfg_defaults.h"
#include "configs/cfg_model.h"
#include "engine/engine_strategy.h"
#include "test_framework.h"

namespace {

kestrel::engine::MatchInput input(std::uint16_t dport, kestrel::l7::Proto proto,
                                  std::string_view host) {
  kestrel::engine::MatchInput value;
  value.dport = dport;
  value.proto = proto;
  value.host = host;
  return value;
}

}  // namespace

TEST(profile_compiles_default_config) {
  const auto compiled = kestrel::cfg::compile(kestrel::cfg::make_default());
  CHECK(compiled.has_value());
  const auto profile = kestrel::engine::Profile::compile(*compiled);
  CHECK(profile.has_value());
  CHECK_EQ(profile->size(), 1u);
  const auto candidates = profile->candidates(input(443, kestrel::l7::Proto::tls, "example.com"));
  CHECK_EQ(candidates.size(), 1u);
  CHECK_EQ(candidates[0], 0u);
}

TEST(profile_filters_by_l7_port_and_host) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  config.strategies[0].hosts = {"special.example"};
  kestrel::cfg::Strategy second = config.strategies[0];
  second.name = "second";
  second.hosts.clear();
  config.strategies.push_back(second);

  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  const auto profile = kestrel::engine::Profile::compile(*compiled);
  CHECK(profile.has_value());

  // Both match the special host; only the second matches other hosts.
  CHECK_EQ(profile->candidates(input(443, kestrel::l7::Proto::tls, "special.example")).size(), 2u);
  const auto other_candidates =
      profile->candidates(input(443, kestrel::l7::Proto::tls, "other.example"));
  CHECK_EQ(other_candidates.size(), 1u);
  CHECK_EQ(other_candidates[0], 1u);

  // Wrong port / protocol match nothing.
  CHECK(profile->candidates(input(80, kestrel::l7::Proto::tls, "special.example")).empty());
  CHECK(profile->candidates(input(443, kestrel::l7::Proto::http, "special.example")).empty());
}

TEST(profile_by_index_and_match) {
  const auto compiled = kestrel::cfg::compile(kestrel::cfg::make_default());
  CHECK(compiled.has_value());
  const auto profile = kestrel::engine::Profile::compile(*compiled);
  CHECK(profile.has_value());
  const auto* strategy = profile->by_index(0);
  CHECK(strategy != nullptr);
  CHECK_EQ(strategy->name, std::string("default"));
  CHECK(profile->by_index(99) == nullptr);

  const auto* matched = profile->match(input(443, kestrel::l7::Proto::tls, ""));
  CHECK(matched != nullptr);
  CHECK_EQ(matched->index, 0u);
}

TEST(profile_rejects_empty_config) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  config.strategies.clear();
  kestrel::cfg::CompiledConfig compiled;
  compiled.cfg = config;
  const auto profile = kestrel::engine::Profile::compile(compiled);
  CHECK(!profile.has_value());
}

TEST(profile_skips_host_restricted_strategies_without_a_host) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  config.strategies[0].hosts = {"only.example"};
  kestrel::cfg::Strategy hostless = config.strategies[0];
  hostless.name = "hostless";
  hostless.hosts.clear();
  config.strategies.push_back(hostless);

  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  const auto profile = kestrel::engine::Profile::compile(*compiled);
  CHECK(profile.has_value());

  // ECH / no SNI: the empty host must not silently match a restricted strategy.
  const auto candidates = profile->candidates(input(443, kestrel::l7::Proto::tls, ""));
  CHECK_EQ(candidates.size(), 1u);
  CHECK_EQ(candidates[0], 1u);
}

TEST(profile_ech_class_only_matches_ech_flows) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  config.strategies[0].dpi = "ech";
  kestrel::cfg::Strategy fallback = config.strategies[0];
  fallback.name = "fallback";
  fallback.dpi.clear();
  config.strategies.push_back(fallback);
  const auto compiled = kestrel::cfg::compile(config);
  CHECK(compiled.has_value());
  const auto profile = kestrel::engine::Profile::compile(*compiled);
  CHECK(profile.has_value());

  const auto plain = profile->candidates(input(443, kestrel::l7::Proto::tls, "x.example"));
  CHECK_EQ(plain.size(), 1u);
  CHECK_EQ(plain[0], 1u);  // ECH-only strategy skipped

  auto ech_input = input(443, kestrel::l7::Proto::tls, "");
  ech_input.ech = true;
  const auto with_ech = profile->candidates(ech_input);
  CHECK_EQ(with_ech.size(), 2u);
  CHECK_EQ(with_ech[0], 0u);
}
