#include "util/time.h"

#include <array>
#include <chrono>
#include <ctime>

namespace kestrel::time {

std::uint64_t monotonic_ms() {
  const auto now = std::chrono::steady_clock::now().time_since_epoch();
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(now).count());
}

std::string rfc3339_now() {
  using std::chrono::system_clock;
  const auto now = system_clock::now();
  const std::time_t seconds = system_clock::to_time_t(now);

  std::tm local{};
  localtime_r(&seconds, &local);

  std::array<char, 64> buffer{};
  const std::size_t written =
      std::strftime(buffer.data(), buffer.size(), "%Y-%m-%dT%H:%M:%S%z", &local);
  if (written == 0) {
    return "1970-01-01T00:00:00+00:00";
  }

  std::string stamp(buffer.data(), written);
  // %z yields "+0500"; RFC 3339 wants "+05:00". Insert the colon only when the
  // offset is still in the compact form.
  if (stamp.size() >= 5) {
    const std::size_t offset = stamp.size() - 5;
    const char sign = stamp[offset];
    if ((sign == '+' || sign == '-') && stamp[offset + 3] != ':') {
      stamp.insert(stamp.size() - 2, ":");
    }
  }
  return stamp;
}

}  // namespace kestrel::time
