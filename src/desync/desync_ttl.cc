#include "desync/desync_ttl.h"

#include <cstdint>
#include <vector>

#include <utility>
#include "packets/pkt_rewrite.h"

namespace kestrel::desync {

Result<split::Plan> plan_ttl_rewrite(const pkt::PktView& view, std::uint8_t ttl) {
  if (view.l4 == pkt::L4Proto::other) {
    return fail(Err::runtime, "ttl: unsupported L4 protocol");
  }
  std::vector<std::uint8_t> bytes(view.bytes.begin(), view.bytes.end());
  const auto rewritten = pkt::set_ttl(bytes, ttl);
  if (!rewritten) {
    return std::unexpected(rewritten.error());
  }
  split::Plan plan;
  plan.order = split::Order::forward;
  plan.payload_len = view.payload_len;
  plan.emissions.push_back(split::Emission{std::move(bytes)});
  return plan;
}

std::uint8_t resolve_fake_ttl(std::uint8_t requested, std::uint8_t fallback) {
  std::uint8_t ttl = requested == 0 ? fallback : requested;
  if (ttl == 0) {
    ttl = 8;
  }
  if (ttl > 32) {
    ttl = 32;
  }
  return ttl;
}

}  // namespace kestrel::desync
