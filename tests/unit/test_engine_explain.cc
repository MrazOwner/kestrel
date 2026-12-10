#include <cstddef>
#include <string>

#include "engine/engine_explain.h"
#include "test_framework.h"

namespace {

kestrel::engine::Explanation sample() {
  kestrel::engine::Explanation explanation;
  explanation.reason = kestrel::engine::Reason::strategy_applied;
  explanation.flow = "10.0.0.1:50000 -> 10.0.0.2:443 tcp";
  explanation.host = "example.com";
  explanation.strategy = "default";
  explanation.strategy_index = 0;
  explanation.emissions = 3;
  explanation.detail = "split@63 parts=2,fake(ttl+badsum)";
  return explanation;
}

}  // namespace

TEST(explain_format_text_has_reason_strategy_and_hint) {
  const std::string text = kestrel::engine::format_text(sample());
  CHECK(text.find("reason=strategy_applied") != std::string::npos);
  CHECK(text.find("host=example.com") != std::string::npos);
  CHECK(text.find("strategy=default") != std::string::npos);
  CHECK(text.find("emissions=3") != std::string::npos);
  CHECK(text.find("replacement packets emitted") != std::string::npos);
}

TEST(explain_format_json_has_keys) {
  const std::string json = kestrel::engine::format_json(sample());
  CHECK(json.find("\"reason\":\"strategy_applied\"") != std::string::npos);
  CHECK(json.find("\"host\":\"example.com\"") != std::string::npos);
  CHECK(json.find("\"strategy\":\"default\"") != std::string::npos);
  CHECK(json.find("\"emissions\":3") != std::string::npos);
  CHECK(json.find("\"hint\":") != std::string::npos);
}

TEST(explain_log_ring_keeps_last_entries) {
  kestrel::engine::ExplainLog log(2);
  CHECK(!log.last().has_value());

  auto first = sample();
  first.host = "one.example";
  log.push(first);
  auto second = sample();
  second.host = "two.example";
  log.push(second);
  auto third = sample();
  third.host = "three.example";
  log.push(third);

  CHECK_EQ(log.size(), 2u);
  const auto last = log.last();
  CHECK(last.has_value());
  CHECK_EQ(last->host, std::string("three.example"));
  const auto recent = log.recent(1);
  CHECK_EQ(recent.size(), 1u);
  CHECK_EQ(recent[0].host, std::string("three.example"));
}

TEST(explain_reason_hints_are_stable) {
  CHECK_EQ(kestrel::engine::to_string(kestrel::engine::Reason::no_strategy),
           std::string_view("no_strategy"));
  CHECK_EQ(kestrel::engine::to_string(kestrel::engine::Reason::shield_drop),
           std::string_view("shield_drop"));
  CHECK(!kestrel::engine::hint(kestrel::engine::Reason::no_strategy).empty());
}
