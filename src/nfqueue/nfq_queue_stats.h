#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "util/result.h"

namespace kestrel::nfq {

// One line of /proc/net/netfilter/nfnetlink_queue.
struct QueueStats {
  std::uint32_t queue_num{0};
  std::uint32_t portid{0};
  std::uint32_t queue_total{0};
  std::uint32_t copy_mode{0};
  std::uint32_t queue_dropped{0};
  std::uint32_t user_dropped{0};
  std::uint32_t id_sequence{0};
  std::uint32_t flags{0};
  std::uint32_t maxlen{0};
};

// Reads kernel-side queue counters. These are the only way to see drops that
// happen before userspace (queue full, netlink overflow).
[[nodiscard]] Result<std::vector<QueueStats>> read_queue_stats();

[[nodiscard]] std::string format_stats(const std::vector<QueueStats>& stats);

}  // namespace kestrel::nfq
