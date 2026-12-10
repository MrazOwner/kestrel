#include "nfqueue/nfq.h"

#include <linux/netfilter.h>

#include <cstdint>

#include "log/log.h"
#include "util/str.h"

namespace kestrel::nfq {

void Nfq::verdict_accept(nfq_q_handle* queue, std::uint32_t id) {
  nfq_set_verdict(queue, id, NF_ACCEPT, 0, nullptr);
  ++stats_.accepted;
}

Result<void> Nfq::accept(std::uint32_t id) {
  const auto position = held_.find(id);
  if (position == held_.end()) {
    return fail(Err::runtime, "nfqueue: unknown held packet id " + str::from_u64(id));
  }
  verdict_accept(position->second, id);
  held_.erase(position);
  log_trace(log::Sub::nfq, log::Event::packet_trace, "accepted held packet",
            {{"id", str::from_u64(id)}});
  return {};
}

Result<void> Nfq::drop(std::uint32_t id) {
  const auto position = held_.find(id);
  if (position == held_.end()) {
    return fail(Err::runtime, "nfqueue: unknown held packet id " + str::from_u64(id));
  }
  nfq_set_verdict(position->second, id, NF_DROP, 0, nullptr);
  ++stats_.dropped;
  held_.erase(position);
  log_trace(log::Sub::nfq, log::Event::packet_trace, "dropped held packet",
            {{"id", str::from_u64(id)}});
  return {};
}

void Nfq::release_all() {
  for (const auto& [id, queue] : held_) {
    nfq_set_verdict(queue, id, NF_ACCEPT, 0, nullptr);
    ++stats_.accepted;
  }
  held_.clear();
}

}  // namespace kestrel::nfq
