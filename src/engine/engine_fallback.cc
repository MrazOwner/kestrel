#include "engine/engine_fallback.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace kestrel::engine {

namespace {

constexpr std::uint64_t k_backoff_base_ms = 1000;
constexpr std::uint64_t k_backoff_max_ms = 60'000;
constexpr std::uint64_t k_entry_ttl_ms = std::uint64_t{30} * 60 * 1000;

std::uint64_t backoff_for(std::uint32_t failures) {
  const std::uint32_t shift = std::min<std::uint32_t>(failures, 6);
  const std::uint64_t delay = k_backoff_base_ms << shift;
  return std::min(delay, k_backoff_max_ms);
}

}  // namespace

std::size_t Fallback::choose(std::string_view host, const std::vector<std::size_t>& candidates,
                             std::uint64_t now_ms) {
  if (candidates.empty()) {
    return 0;
  }
  if (host.empty()) {
    return candidates.front();
  }

  auto& entry = entries_[std::string(host)];
  if (entry.candidates != candidates) {
    // Config changed or first time: restart from the first candidate.
    entry.candidates = candidates;
    entry.cursor = 0;
  }
  entry.last_seen_ms = now_ms;
  entry.cursor %= entry.candidates.size();
  return entry.candidates[entry.cursor];
}

void Fallback::report_failure(std::string_view host, std::uint64_t now_ms) {
  if (host.empty()) {
    return;
  }
  auto& entry = entries_[std::string(host)];
  ++entry.failures;
  entry.last_seen_ms = now_ms;
  if (!entry.candidates.empty()) {
    entry.cursor = (entry.cursor + 1) % entry.candidates.size();
  }
  entry.next_try_ms = now_ms + backoff_for(entry.failures);
}

void Fallback::report_success(std::string_view host) {
  if (host.empty()) {
    return;
  }
  const auto position = entries_.find(std::string(host));
  if (position == entries_.end()) {
    return;
  }
  position->second.failures = 0;
  position->second.next_try_ms = 0;
}

void Fallback::expire(std::uint64_t now_ms) {
  for (auto it = entries_.begin(); it != entries_.end();) {
    const Entry& entry = it->second;
    const bool healthy = entry.failures == 0;
    const bool expired =
        now_ms > entry.last_seen_ms && (now_ms - entry.last_seen_ms) > k_entry_ttl_ms;
    if (healthy && expired) {
      it = entries_.erase(it);
    } else {
      ++it;
    }
  }
}

}  // namespace kestrel::engine
