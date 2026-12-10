#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace kestrel::engine {

// Per-host strategy memory: when a strategy visibly failed, the next connection
// to the same host starts with the next candidate and the failed one backs off.
// A packet-level daemon cannot retry an already broken connection, so this is
// the only meaningful retry mechanism.
class Fallback {
 public:
  // Picks a candidate for `host`. Empty host or empty candidates fall back to 0.
  [[nodiscard]] std::size_t choose(std::string_view host,
                                   const std::vector<std::size_t>& candidates,
                                   std::uint64_t now_ms);

  void report_failure(std::string_view host, std::uint64_t now_ms);
  void report_success(std::string_view host);

  // Drops host entries that have been healthy and idle for longer than ttl_ms.
  void expire(std::uint64_t now_ms);

  [[nodiscard]] std::size_t size() const {
    return entries_.size();
  }

 private:
  struct Entry {
    std::vector<std::size_t> candidates;
    std::size_t cursor{0};
    std::uint32_t failures{0};
    std::uint64_t next_try_ms{0};
    std::uint64_t last_seen_ms{0};
  };

  std::unordered_map<std::string, Entry> entries_;
};

}  // namespace kestrel::engine
