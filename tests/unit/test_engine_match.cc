#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "configs/cfg_defaults.h"
#include "configs/cfg_model.h"
#include "engine/engine_match.h"
#include "l7/l7.h"
#include "test_framework.h"

namespace {

kestrel::cfg::Config config_with_hosts(std::vector<std::string> hosts,
                                       kestrel::cfg::L7 l7 = kestrel::cfg::L7::tls) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  config.strategies[0].hosts = std::move(hosts);
  config.strategies[0].l7 = l7;
  config.strategies[0].dports = {443};
  return config;
}

kestrel::engine::MatchInput input_for(std::string_view host,
                                      kestrel::l7::Proto proto = kestrel::l7::Proto::tls) {
  kestrel::engine::MatchInput input;
  input.dport = 443;
  input.proto = proto;
  input.host = host;
  return input;
}

}  // namespace

TEST(match_host_exact_and_subdomain) {
  CHECK(kestrel::engine::host_matches("example.com", "example.com"));
  CHECK(kestrel::engine::host_matches("example.com", "cdn.example.com"));
  CHECK(kestrel::engine::host_matches("EXAMPLE.com", "cdn.example.COM"));
  CHECK(!kestrel::engine::host_matches("example.com", "notexample.com"));
  CHECK(!kestrel::engine::host_matches("example.com", "example.com.evil.org"));
  CHECK(!kestrel::engine::host_matches("example.com", ""));
  CHECK(kestrel::engine::host_matches("", "anything"));
}

TEST(match_strategy_by_l7_and_port) {
  const kestrel::cfg::Config config = kestrel::cfg::make_default();
  const auto matched = kestrel::engine::match_strategy(config, input_for("example.com"));
  CHECK(matched.has_value());
  CHECK_EQ(matched.value_or(999u), 0u);

  const auto wrong_port = kestrel::engine::match_strategy(
      config, kestrel::engine::MatchInput{80, kestrel::l7::Proto::tls, "example.com", false});
  CHECK(!wrong_port.has_value());

  const auto wrong_l7 = kestrel::engine::match_strategy(
      config, kestrel::engine::MatchInput{443, kestrel::l7::Proto::http, "example.com", false});
  CHECK(!wrong_l7.has_value());
}

TEST(match_strategy_by_host_patterns) {
  const kestrel::cfg::Config config = config_with_hosts({"youtube.com", "googlevideo.com"});

  CHECK(kestrel::engine::match_strategy(config, input_for("youtube.com")).has_value());
  CHECK(kestrel::engine::match_strategy(config, input_for("www.youtube.com")).has_value());
  CHECK(kestrel::engine::match_strategy(config, input_for("rr1.googlevideo.com")).has_value());
  CHECK(!kestrel::engine::match_strategy(config, input_for("example.com")).has_value());
  CHECK(!kestrel::engine::match_strategy(config, input_for("")).has_value());
}

TEST(match_strategy_without_sni_still_matches_any_host) {
  const kestrel::cfg::Config config = kestrel::cfg::make_default();
  CHECK(kestrel::engine::match_strategy(config, input_for("")).has_value());
}

TEST(match_strategy_prefers_first_match) {
  kestrel::cfg::Config config = kestrel::cfg::make_default();
  kestrel::cfg::Strategy second = config.strategies[0];
  second.name = "second";
  second.hosts = {"example.com"};
  config.strategies.push_back(second);

  const auto matched = kestrel::engine::match_strategy(config, input_for("example.com"));
  CHECK(matched.has_value());
  CHECK_EQ(matched.value_or(999u), 0u);
}
