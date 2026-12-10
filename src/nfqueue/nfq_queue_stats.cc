#include "nfqueue/nfq_queue_stats.h"

#include <cstddef>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include "util/str.h"

namespace kestrel::nfq {

namespace {

constexpr const char* k_stats_path = "/proc/net/netfilter/nfnetlink_queue";

Result<std::vector<std::uint64_t>> parse_numbers(const std::string& line) {
  std::istringstream stream(line);
  std::vector<std::uint64_t> values;
  std::string token;
  while (stream >> token) {
    const auto value = str::parse_u64(token);
    if (!value.has_value()) {
      return fail(Err::nfqueue,
                  "nfqueue: unexpected token in " + std::string(k_stats_path) + ": " + token);
    }
    values.push_back(*value);
  }
  return values;
}

}  // namespace

Result<std::vector<QueueStats>> read_queue_stats() {
  std::ifstream file(k_stats_path);
  if (!file.is_open()) {
    return fail(Err::nfqueue, std::string("nfqueue: cannot open ") + k_stats_path +
                                  " (nfnetlink_queue is not loaded yet?)");
  }

  std::vector<QueueStats> stats;
  std::string line;
  while (std::getline(file, line)) {
    if (str::trim(line).empty()) {
      continue;
    }
    const auto values = parse_numbers(line);
    if (!values) {
      return std::unexpected(values.error());
    }
    if (values->size() < 9) {
      return fail(Err::nfqueue, std::string("nfqueue: unexpected column count in ") + k_stats_path +
                                    " (" + str::from_u64(values->size()) +
                                    ", expected at least 9)");
    }
    QueueStats entry;
    entry.queue_num = static_cast<std::uint32_t>((*values)[0]);
    entry.portid = static_cast<std::uint32_t>((*values)[1]);
    entry.queue_total = static_cast<std::uint32_t>((*values)[2]);
    entry.copy_mode = static_cast<std::uint32_t>((*values)[3]);
    entry.queue_dropped = static_cast<std::uint32_t>((*values)[4]);
    entry.user_dropped = static_cast<std::uint32_t>((*values)[5]);
    entry.id_sequence = static_cast<std::uint32_t>((*values)[6]);
    entry.flags = static_cast<std::uint32_t>((*values)[7]);
    entry.maxlen = static_cast<std::uint32_t>((*values)[8]);
    stats.push_back(entry);
  }
  return stats;
}

std::string format_stats(const std::vector<QueueStats>& stats) {
  std::string out;
  for (const QueueStats& entry : stats) {
    out.append("queue=");
    out.append(str::from_u64(entry.queue_num));
    out.append(" total=");
    out.append(str::from_u64(entry.queue_total));
    out.append(" queue_dropped=");
    out.append(str::from_u64(entry.queue_dropped));
    out.append(" user_dropped=");
    out.append(str::from_u64(entry.user_dropped));
    out.append(" maxlen=");
    out.append(str::from_u64(entry.maxlen));
    out.push_back('\n');
  }
  return out;
}

}  // namespace kestrel::nfq
