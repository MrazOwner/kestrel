#include <cstdint>

#include "engine/engine_flow.h"
#include "packets/pkt_flow.h"
#include "test_framework.h"

namespace {

kestrel::pkt::FlowKey key_for(std::uint16_t sport) {
  kestrel::pkt::FlowKey key;
  key.version = kestrel::pkt::IpVersion::v4;
  key.src = {10, 0, 0, 1};
  key.dst = {10, 0, 0, 2};
  key.sport = sport;
  key.dport = 443;
  key.protocol = 6;
  return key;
}

}  // namespace

TEST(flow_table_create_and_find) {
  kestrel::engine::FlowTable table(8);
  bool created = false;
  kestrel::engine::FlowState& state = table.find_or_create(key_for(1000), 100, created);
  CHECK(created);
  CHECK_EQ(state.key.sport, 1000);
  CHECK(state.stage == kestrel::engine::FlowStage::fresh);
  CHECK_EQ(table.size(), 1u);

  bool created_again = true;
  kestrel::engine::FlowState& same = table.find_or_create(key_for(1000), 200, created_again);
  CHECK(!created_again);
  CHECK_EQ(same.last_activity_ms, 200u);
  CHECK_EQ(table.size(), 1u);
  CHECK(table.find(key_for(1000)) != nullptr);
  CHECK(table.find(key_for(1001)) == nullptr);
}

TEST(flow_table_evicts_expired) {
  kestrel::engine::FlowTable table(8);
  bool created = false;
  table.find_or_create(key_for(1), 0, created);
  table.find_or_create(key_for(2), 1000, created);
  CHECK_EQ(table.evict_expired(1500, 1000), 1u);  // flow 1 idle for 1500 > 1000
  CHECK_EQ(table.size(), 1u);
  CHECK(table.find(key_for(1)) == nullptr);
  CHECK(table.find(key_for(2)) != nullptr);
}

TEST(flow_table_respects_capacity) {
  kestrel::engine::FlowTable table(2);
  bool created = false;
  table.find_or_create(key_for(1), 10, created);
  table.find_or_create(key_for(2), 20, created);
  table.find_or_create(key_for(3), 30, created);
  CHECK_EQ(table.size(), 2u);
  CHECK(table.find(key_for(1)) == nullptr);  // least recently active evicted
  CHECK(table.find(key_for(2)) != nullptr);
  CHECK(table.find(key_for(3)) != nullptr);
}

TEST(flow_table_lists_collecting_flows) {
  kestrel::engine::FlowTable table(8);
  bool created = false;
  table.find_or_create(key_for(1), 0, created).stage = kestrel::engine::FlowStage::collecting;
  table.find_or_create(key_for(2), 0, created).stage = kestrel::engine::FlowStage::fresh;
  CHECK_EQ(table.collecting().size(), 1u);
}

TEST(flow_state_holds_ids_and_reasm) {
  kestrel::engine::FlowTable table(8);
  bool created = false;
  kestrel::engine::FlowState& state = table.find_or_create(key_for(7), 0, created);
  state.held_ids = {11, 12, 13};
  const std::vector<std::uint8_t> chunk = {1, 2, 3};
  CHECK(state.reasm.append(500, chunk));
  CHECK_EQ(state.reasm.size(), 3u);
  CHECK_EQ(state.held_ids.size(), 3u);
}
