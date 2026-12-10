#include <string>
#include <vector>

#include "test_framework.h"
#include "util/str.h"

TEST(str_trim) {
  CHECK_EQ(kestrel::str::trim("  hello \t\n"), std::string("hello"));
  CHECK_EQ(kestrel::str::trim(""), std::string(""));
  CHECK_EQ(kestrel::str::trim("   "), std::string(""));
}

TEST(str_split_join) {
  const auto parts = kestrel::str::split("a,b,,c", ',');
  CHECK_EQ(parts.size(), 4u);
  CHECK_EQ(parts[0], std::string("a"));
  CHECK_EQ(parts[1], std::string("b"));
  CHECK_EQ(parts[2], std::string(""));
  CHECK_EQ(parts[3], std::string("c"));
  CHECK_EQ(kestrel::str::join(parts, "/"), std::string("a/b//c"));
}

TEST(str_case) {
  CHECK_EQ(kestrel::str::to_lower("HeLLo"), std::string("hello"));
  CHECK(kestrel::str::iequals("TLS", "tls"));
  CHECK(!kestrel::str::iequals("tls", "http"));
  CHECK(!kestrel::str::iequals("tls", "tls "));
}

TEST(str_parse_u64) {
  CHECK_EQ(kestrel::str::parse_u64("0").value_or(999), 0u);
  CHECK_EQ(kestrel::str::parse_u64("18446744073709551615").value_or(0), 18446744073709551615ULL);
  CHECK(!kestrel::str::parse_u64(""));
  CHECK(!kestrel::str::parse_u64("-1"));
  CHECK(!kestrel::str::parse_u64("+1"));
  CHECK(!kestrel::str::parse_u64("1x"));
  CHECK(!kestrel::str::parse_u64(" 1"));
  CHECK(!kestrel::str::parse_u64("18446744073709551616"));
}

TEST(str_parse_u16) {
  CHECK_EQ(kestrel::str::parse_u16("0").value_or(1), 0);
  CHECK_EQ(kestrel::str::parse_u16("65535").value_or(0), 65535);
  CHECK(!kestrel::str::parse_u16("65536"));
}

TEST(str_parse_bool) {
  CHECK(kestrel::str::parse_bool("true").value_or(false));
  CHECK(kestrel::str::parse_bool("YES").value_or(false));
  CHECK(kestrel::str::parse_bool("on").value_or(false));
  CHECK(kestrel::str::parse_bool("1").value_or(false));
  CHECK(!kestrel::str::parse_bool("false").value_or(true));
  CHECK(!kestrel::str::parse_bool("0").value_or(true));
  CHECK(!kestrel::str::parse_bool("maybe").has_value());
}

TEST(str_from_u64) {
  CHECK_EQ(kestrel::str::from_u64(0), std::string("0"));
  CHECK_EQ(kestrel::str::from_u64(8443), std::string("8443"));
  CHECK_EQ(kestrel::str::from_u64(18446744073709551615ULL), std::string("18446744073709551615"));
}
