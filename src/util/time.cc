#include "util/time.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <string>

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
#ifdef _WIN32
  localtime_s(&local, &seconds);
#else
  localtime_r(&seconds, &local);
#endif

  std::array<char, 64> buffer{};
  const std::size_t written =
      std::strftime(buffer.data(), buffer.size(), "%Y-%m-%dT%H:%M:%S", &local);
  if (written == 0) {
    return "1970-01-01T00:00:00+00:00";
  }

  // Compute the numeric UTC offset without %z: MSVC does not support it in all
  // CRT versions, and the offset is easy to derive from mktime().
  std::tm copy = local;
  const std::time_t local_epoch = std::mktime(&copy);
  long offset_minutes = 0;
  if (local_epoch != static_cast<std::time_t>(-1)) {
    offset_minutes = static_cast<long>((local_epoch - seconds) / 60);
  }
  const char sign = offset_minutes < 0 ? '-' : '+';
  const long absolute = offset_minutes < 0 ? -offset_minutes : offset_minutes;

  std::array<char, 16> offset{};
  const int offset_hours = static_cast<int>(absolute / 60);
  const int offset_minutes_part = static_cast<int>(absolute % 60);
  std::snprintf(offset.data(), offset.size(), "%c%02d:%02d", sign, offset_hours,
                offset_minutes_part);
  std::string stamp(buffer.data(), written);
  stamp.append(offset.data());
  return stamp;
}

}  // namespace kestrel::time
