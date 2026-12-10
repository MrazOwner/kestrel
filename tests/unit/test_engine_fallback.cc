#include <cstdint>
#include <string>
#include <vector>

#include "engine/engine_fallback.h"
#include "test_framework.h"

TEST(fallback_picks_first_candidate_for_new_host) {
  kestrel::engine::Fallback fallback;
  CHECK_EQ(fallback.choose("example.com", {3, 7}, 1000), 3u);
  CHECK_EQ(fallback.choose("example.com", {3, 7}, 2000), 3u);
}

TEST(fallback_empty_host_or_candidates) {
  kestrel::engine::Fallback fallback;
  CHECK_EQ(fallback.choose("", {3, 7}, 1000), 3u);
  CHECK_EQ(fallback.choose("host", {}, 1000), 0u);
}

TEST(fallback_advances_after_failure_and_wraps) {
  kestrel::engine::Fallback fallback;
  CHECK_EQ(fallback.choose("host", {3, 7}, 1000), 3u);
  fallback.report_failure("host", 1000);
  CHECK_EQ(fallback.choose("host", {3, 7}, 1100), 7u);
  fallback.report_failure("host", 1200);
  CHECK_EQ(fallback.choose("host", {3, 7}, 1300), 3u);
}

TEST(fallback_success_resets_failure_count) {
  kestrel::engine::Fallback fallback;
  CHECK_EQ(fallback.choose("host", {3, 7}, 1000), 3u);
  fallback.report_failure("host", 1000);
  CHECK_EQ(fallback.choose("host", {3, 7}, 1100), 7u);
  fallback.report_success("host");
  CHECK_EQ(fallback.choose("host", {3, 7}, 1200), 7u);  // cursor kept, healthy
}

TEST(fallback_hosts_are_independent) {
  kestrel::engine::Fallback fallback;
  (void)fallback.choose("a.example", {0, 1}, 1000);
  (void)fallback.choose("b.example", {0, 1}, 1000);
  fallback.report_failure("a.example", 1000);
  CHECK_EQ(fallback.choose("a.example", {0, 1}, 1100), 1u);
  CHECK_EQ(fallback.choose("b.example", {0, 1}, 1100), 0u);
  CHECK_EQ(fallback.size(), 2u);
}

TEST(fallback_candidates_change_resets_cursor) {
  kestrel::engine::Fallback fallback;
  (void)fallback.choose("host", {0, 1}, 1000);
  fallback.report_failure("host", 1000);
  // Config reload gave a different candidate list: start over.
  CHECK_EQ(fallback.choose("host", {5, 9}, 1100), 5u);
}

TEST(fallback_expires_healthy_idle_entries) {
  kestrel::engine::Fallback fallback;
  (void)fallback.choose("host", {0, 1}, 1000);
  fallback.expire(1000 + 60'000);
  CHECK_EQ(fallback.size(), 1u);
  fallback.expire(1000 + 31 * 60 * 1000);
  CHECK_EQ(fallback.size(), 0u);
}
