#include "desync/desync_dup.h"

#include <cstddef>
#include <cstdint>
#include <vector>

#include <utility>
#include "packets/pkt_rewrite.h"

namespace kestrel::desync {

Result<split::Plan> plan_dup(const pkt::PktView& view, unsigned count) {
  if (view.l4 != pkt::L4Proto::tcp) {
    return fail(Err::runtime, "dup: packet is not TCP");
  }
  if (count < 2 || count > 16) {
    return fail(Err::runtime, "dup: count must be 2..16");
  }

  split::Plan plan;
  plan.order = split::Order::forward;
  plan.payload_len = view.payload_len;
  plan.emissions.reserve(count);
  for (unsigned copy = 0; copy < count; ++copy) {
    std::vector<std::uint8_t> bytes(view.bytes.begin(), view.bytes.end());
    if (copy + 1 < count) {
      const auto rewritten = pkt::set_ttl(bytes, 1);
      if (!rewritten) {
        return std::unexpected(rewritten.error());
      }
    }
    plan.emissions.push_back(split::Emission{std::move(bytes)});
  }
  return plan;
}

}  // namespace kestrel::desync
