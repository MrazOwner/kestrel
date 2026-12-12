#include "engine/engine_explain.h"

#include <cstddef>
#include <deque>
#include <string>
#include <vector>

#include <optional>
#include <string_view>
#include <utility>
#include "log/log_fmt.h"
#include "util/str.h"

namespace kestrel::engine {

namespace {

void append_field(std::string& out, std::string_view key, std::string_view value) {
  if (value.empty()) {
    return;
  }
  out.push_back(' ');
  out.append(key);
  out.push_back('=');
  out.append(value);
}

}  // namespace

std::string format_text(const Explanation& explanation) {
  std::string out;
  out.append("reason=");
  out.append(to_string(explanation.reason));
  append_field(out, "flow", explanation.flow);
  append_field(out, "host", explanation.host);
  append_field(out, "strategy", explanation.strategy);
  if (!explanation.strategy.empty()) {
    out.append(" [");
    out.append(str::from_u64(explanation.strategy_index));
    out.push_back(']');
  }
  if (explanation.emissions > 0) {
    append_field(out, "emissions", str::from_u64(explanation.emissions));
  }
  append_field(out, "detail", explanation.detail);
  const std::string_view hint_text = hint(explanation.reason);
  if (!hint_text.empty()) {
    out.append(" — ");
    out.append(hint_text);
  }
  return out;
}

std::string format_json(const Explanation& explanation) {
  std::string out = "{\"reason\":\"";
  out.append(to_string(explanation.reason));
  out.append("\",\"flow\":\"");
  out.append(log::json_escape(explanation.flow));
  out.append("\",\"host\":\"");
  out.append(log::json_escape(explanation.host));
  out.append("\",\"strategy\":\"");
  out.append(log::json_escape(explanation.strategy));
  out.append("\",\"strategy_index\":");
  out.append(str::from_u64(explanation.strategy_index));
  out.append(",\"emissions\":");
  out.append(str::from_u64(explanation.emissions));
  out.append(",\"detail\":\"");
  out.append(log::json_escape(explanation.detail));
  out.append("\",\"hint\":\"");
  out.append(log::json_escape(hint(explanation.reason)));
  out.push_back('"');
  out.push_back('}');
  return out;
}

ExplainLog::ExplainLog(std::size_t capacity) : capacity_(capacity == 0 ? 1 : capacity) {}

void ExplainLog::push(Explanation explanation) {
  ring_.push_back(std::move(explanation));
  while (ring_.size() > capacity_) {
    ring_.pop_front();
  }
}

std::optional<Explanation> ExplainLog::last() const {
  if (ring_.empty()) {
    return std::nullopt;
  }
  return ring_.back();
}

std::vector<Explanation> ExplainLog::recent(std::size_t limit) const {
  std::vector<Explanation> result;
  const std::size_t count = limit < ring_.size() ? limit : ring_.size();
  result.reserve(count);
  for (std::size_t i = ring_.size() - count; i < ring_.size(); ++i) {
    result.push_back(ring_[i]);
  }
  return result;
}

}  // namespace kestrel::engine
