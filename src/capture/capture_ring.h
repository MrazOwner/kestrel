#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <string_view>
#include <vector>

#include "engine/engine_explain.h"

namespace kestrel::capture {

// One blackbox entry: a packet plus the decision it produced (if any).
struct CaptureEvent {
  std::uint64_t timestamp_us{0};
  bool egress{true};
  bool has_decision{false};
  engine::Explanation decision;
  std::vector<std::uint8_t> packet;
  std::string comment;
};

// Bounded ring of recent events kept in memory. Enough to understand "what
// happened right before it broke" without writing everything to disk.
class CaptureRing {
 public:
  explicit CaptureRing(std::size_t capacity);

  void push(CaptureEvent event);
  [[nodiscard]] std::size_t size() const {
    return ring_.size();
  }
  [[nodiscard]] std::size_t capacity() const {
    return capacity_;
  }
  [[nodiscard]] std::vector<CaptureEvent> recent(std::size_t limit) const;
  [[nodiscard]] std::string to_jsonl(std::size_t limit) const;

 private:
  std::deque<CaptureEvent> ring_;
  std::size_t capacity_;
};

}  // namespace kestrel::capture
