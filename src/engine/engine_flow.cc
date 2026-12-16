#include "engine/engine_flow.h"

#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace kestrel::engine {

FlowTable::FlowTable(std::size_t max_flows) : max_flows_(max_flows == 0 ? 1 : max_flows) {
  flows_.reserve(256);
}

FlowState& FlowTable::find_or_create(const pkt::FlowKey& key, std::uint64_t now_ms, bool& created) {
  const auto existing = flows_.find(key);
  if (existing != flows_.end()) {
    existing->second.last_activity_ms = now_ms;
    created = false;
    return existing->second;
  }

  enforce_capacity();
  FlowState state;
  state.key = key;
  state.last_activity_ms = now_ms;
  created = true;
  const auto [position, inserted] = flows_.emplace(key, std::move(state));
  (void)inserted;
  return position->second;
}

FlowState* FlowTable::find(const pkt::FlowKey& key) {
  const auto position = flows_.find(key);
  return position == flows_.end() ? nullptr : &position->second;
}

void FlowTable::erase(const pkt::FlowKey& key) {
  flows_.erase(key);
}

std::size_t FlowTable::evict_expired(std::uint64_t now_ms, std::uint64_t ttl_ms) {
  std::size_t removed = 0;
  for (auto it = flows_.begin(); it != flows_.end();) {
    // tlsrec keeps per-flow seq/ack translation state; dropping it on idle
    // would break the next packet of a long-lived HTTPS connection.
    if (it->second.seq_translate) {
      ++it;
      continue;
    }
    const bool expired =
        now_ms > it->second.last_activity_ms && (now_ms - it->second.last_activity_ms) > ttl_ms;
    if (expired) {
      it = flows_.erase(it);
      ++removed;
    } else {
      ++it;
    }
  }
  return removed;
}

std::vector<FlowState*> FlowTable::collecting() {
  std::vector<FlowState*> result;
  for (auto& [key, state] : flows_) {
    (void)key;
    if (state.stage == FlowStage::collecting) {
      result.push_back(&state);
    }
  }
  return result;
}

std::vector<FlowState*> FlowTable::all() {
  std::vector<FlowState*> result;
  result.reserve(flows_.size());
  for (auto& [key, state] : flows_) {
    (void)key;
    result.push_back(&state);
  }
  return result;
}

void FlowTable::enforce_capacity() {
  if (flows_.size() < max_flows_) {
    return;
  }
  // Drop the least recently active flow. O(n) but only on insertion pressure.
  auto oldest = flows_.begin();
  for (auto it = flows_.begin(); it != flows_.end(); ++it) {
    if (it->second.last_activity_ms < oldest->second.last_activity_ms) {
      oldest = it;
    }
  }
  flows_.erase(oldest);
}

}  // namespace kestrel::engine
