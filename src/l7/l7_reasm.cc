#include "l7/l7_reasm.h"

#include <cstddef>
#include <cstdint>
#include <span>

namespace kestrel::l7 {

void Reasm::reset() {
  buffer_.clear();
  base_seq_ = 0;
  started_ = false;
}

bool Reasm::append(std::uint32_t seq, std::span<const std::uint8_t> data) {
  if (data.empty()) {
    return true;
  }
  if (!started_) {
    if (data.size() > k_max_bytes) {
      return false;
    }
    base_seq_ = seq;
    buffer_.assign(data.begin(), data.end());
    started_ = true;
    return true;
  }

  // Relative positions are compared as signed 32-bit values: streams are far
  // shorter than 2 GiB, so wraparound is handled correctly by the subtraction.
  const auto relative = [this](std::uint32_t value) {
    return static_cast<std::int32_t>(value - base_seq_);
  };
  const std::int32_t stream_end = static_cast<std::int32_t>(buffer_.size());
  const std::int32_t segment_start = relative(seq);
  const std::int32_t segment_end = segment_start + static_cast<std::int32_t>(data.size());

  if (segment_end <= stream_end) {
    return true;  // fully retransmitted / already covered
  }
  if (segment_start > stream_end) {
    return false;  // gap: we cannot know what is missing
  }

  const std::size_t skip =
      stream_end > segment_start ? static_cast<std::size_t>(stream_end - segment_start) : 0;
  const std::size_t append_length = data.size() - skip;
  if (buffer_.size() + append_length > k_max_bytes) {
    return false;
  }
  buffer_.insert(buffer_.end(), data.begin() + static_cast<std::ptrdiff_t>(skip), data.end());
  return true;
}

}  // namespace kestrel::l7
