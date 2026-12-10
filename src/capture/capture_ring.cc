#include "capture/capture_ring.h"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <vector>

#include "engine/reason.h"
#include "log/log_fmt.h"
#include "util/str.h"

namespace kestrel::capture {

CaptureRing::CaptureRing(std::size_t capacity) : capacity_(capacity == 0 ? 1 : capacity) {}

void CaptureRing::push(CaptureEvent event) {
  ring_.push_back(std::move(event));
  while (ring_.size() > capacity_) {
    ring_.pop_front();
  }
}

std::vector<CaptureEvent> CaptureRing::recent(std::size_t limit) const {
  const std::size_t count = limit < ring_.size() ? limit : ring_.size();
  std::vector<CaptureEvent> result;
  result.reserve(count);
  for (std::size_t i = ring_.size() - count; i < ring_.size(); ++i) {
    result.push_back(ring_[i]);
  }
  return result;
}

std::string CaptureRing::to_jsonl(std::size_t limit) const {
  std::string out;
  const auto events = recent(limit == 0 ? ring_.size() : limit);
  for (const CaptureEvent& event : events) {
    out.append("{\"ts_us\":");
    out.append(str::from_u64(event.timestamp_us));
    out.append(",\"dir\":\"");
    out.append(event.egress ? "out" : "in");
    out.append("\",\"reason\":\"");
    out.append(
        engine::to_string(event.has_decision ? event.decision.reason : engine::Reason::none));
    out.append("\",\"flow\":\"");
    out.append(log::json_escape(event.decision.flow));
    out.append("\",\"host\":\"");
    out.append(log::json_escape(event.decision.host));
    out.append("\",\"strategy\":\"");
    out.append(log::json_escape(event.decision.strategy));
    out.append("\",\"emissions\":");
    out.append(str::from_u64(event.decision.emissions));
    out.append(",\"detail\":\"");
    out.append(
        log::json_escape(event.decision.detail.empty() ? event.comment : event.decision.detail));
    out.append("\",\"packet_len\":");
    out.append(str::from_u64(event.packet.size()));
    out.append("}\n");
  }
  return out;
}

}  // namespace kestrel::capture
