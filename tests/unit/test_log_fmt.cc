#include <string>

#include "log/log_fmt.h"
#include "test_framework.h"

namespace {

kestrel::log::Record make_record() {
  kestrel::log::Record record;
  record.ts = "2026-12-10T16:12:03+05:00";
  record.level = kestrel::log::Level::err;
  record.sub = kestrel::log::Sub::app;
  record.event = kestrel::log::Event::app_start;
  record.msg = "boom";
  record.fields = {{"k", "v"}};
  return record;
}

}  // namespace

TEST(json_escape_specials) {
  CHECK_EQ(kestrel::log::json_escape("a\"b\nc\td"), std::string("a\\\"b\\nc\\td"));
  CHECK_EQ(kestrel::log::json_escape("back\\slash"), std::string("back\\\\slash"));
  CHECK_EQ(kestrel::log::json_escape("\x01"), std::string("\\u0001"));
  // UTF-8 bytes must pass through unchanged.
  CHECK_EQ(kestrel::log::json_escape("дом"), std::string("дом"));
}

TEST(fmt_pretty) {
  const std::string line = kestrel::log::format_pretty(make_record(), false);
  CHECK(line.find("2026-12-10T16:12:03+05:00") == 0);
  CHECK(line.find("ERR") != std::string::npos);
  CHECK(line.find("app") != std::string::npos);
  CHECK(line.find("boom") != std::string::npos);
  CHECK(line.find("k=v") != std::string::npos);
  CHECK(line.find("\x1b[") == std::string::npos);
}

TEST(fmt_pretty_color) {
  const std::string line = kestrel::log::format_pretty(make_record(), true);
  CHECK(line.find("\x1b[31m") != std::string::npos);
  CHECK(line.find("\x1b[0m") != std::string::npos);
}

TEST(fmt_plain_contains_event) {
  const std::string line = kestrel::log::format_plain(make_record());
  CHECK(line.find("app.start") != std::string::npos);
  CHECK(line.find("err") != std::string::npos);
  CHECK(line.find("k=v") != std::string::npos);
}

TEST(fmt_json) {
  const std::string line = kestrel::log::format_json(make_record());
  CHECK(line.find("\"lvl\":\"err\"") != std::string::npos);
  CHECK(line.find("\"sub\":\"app\"") != std::string::npos);
  CHECK(line.find("\"event\":\"app.start\"") != std::string::npos);
  CHECK(line.find("\"kv\":{\"k\":\"v\"}") != std::string::npos);
  CHECK(line.front() == '{');
  CHECK(line.back() == '}');
}

TEST(log_level_parse) {
  CHECK(kestrel::log::parse_level("INFO").value_or(kestrel::log::Level::err) ==
        kestrel::log::Level::info);
  CHECK(kestrel::log::parse_level(" trace ").value_or(kestrel::log::Level::err) ==
        kestrel::log::Level::trace);
  CHECK(!kestrel::log::parse_level("verbose").has_value());
  CHECK(kestrel::log::is_enabled(kestrel::log::Level::info, kestrel::log::Level::warn));
  CHECK(!kestrel::log::is_enabled(kestrel::log::Level::warn, kestrel::log::Level::info));
}
