#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "engine/reason.h"

namespace kestrel::engine {

// One recorded decision: why it happened, for which flow, with which strategy.
struct Explanation {
  std::uint64_t at_ms{0};
  Reason reason{Reason::none};
  std::string flow;
  std::string host;
  std::string strategy;
  std::size_t strategy_index{0};
  std::size_t emissions{0};
  std::string detail;
};

[[nodiscard]] std::string format_text(const Explanation& explanation);
[[nodiscard]] std::string format_json(const Explanation& explanation);

// Ring of the most recent decisions, used by `kestrel explain` and diagnostics.
class ExplainLog {
 public:
  explicit ExplainLog(std::size_t capacity = 64);

  void push(Explanation explanation);
  [[nodiscard]] std::optional<Explanation> last() const;
  [[nodiscard]] std::vector<Explanation> recent(std::size_t limit) const;
  [[nodiscard]] std::size_t size() const {
    return ring_.size();
  }

 private:
  std::deque<Explanation> ring_;
  std::size_t capacity_;
};

}  // namespace kestrel::engine
