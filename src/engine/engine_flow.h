#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "l7/l7_reasm.h"
#include "packets/pkt_flow.h"

namespace kestrel::engine {

enum class FlowStage : std::uint8_t {
  fresh = 0,       // nothing classified yet
  collecting = 1,  // holding packets while the ClientHello is assembled
  decided = 2,     // strategy chosen
  done = 3,        // handled, packets pass through untouched
};

struct FlowState {
  pkt::FlowKey key{};
  FlowStage stage{FlowStage::fresh};
  l7::Reasm reasm;
  // nfqueue ids held until the flow is decided or times out.
  std::vector<std::uint32_t> held_ids;
  std::uint64_t last_activity_ms{0};
  std::uint64_t hold_deadline_ms{0};
  bool has_hold_deadline{false};
  std::optional<std::size_t> strategy_index;
  std::optional<std::size_t> sni_offset;
  std::string host;
  bool tls{false};
  bool ech{false};
  // Copy of the first data packet (headers + payload) used to build emissions.
  std::vector<std::uint8_t> first_packet;
  std::uint32_t first_packet_id{0};
  bool has_first_packet{false};
  // Sequence range already published split: retransmissions inside it must be
  // split again (the kernel retransmits the dropped original, and a full
  // ClientHello on the wire would defeat the desync).
  bool desync_active{false};
  std::uint32_t desync_seq{0};
  std::size_t desync_len{0};
  // Full-stream plan (multi-split): replayed as-is for retransmissions.
  std::uint32_t desync_base_seq{0};
  std::vector<std::vector<std::uint8_t>> desync_emissions;
  // tlsrec adds bytes to the client stream: translate client seq by +delta and
  // server ACKs by -delta for the lifetime of the connection.
  bool seq_translate{false};
  std::uint32_t seq_delta{0};
  std::uint32_t rewrite_start_seq{0};
  std::uint32_t rewrite_end_seq{0};
  bool tlsrec_registered{false};
  // Voice/rtc watchdog state for UDP flows.
  bool udp_watch{false};
  std::uint64_t udp_first_ms{0};
  std::uint64_t udp_last_egress_ms{0};
  std::uint64_t udp_last_ingress_ms{0};
  std::uint32_t udp_egress_packets{0};
  std::uint32_t udp_ingress_packets{0};
  std::uint8_t udp_rearms{0};
  std::uint64_t udp_last_rearm_ms{0};
  bool udp_rearm_pending{false};
  bool udp_stall_seen{false};
  std::uint32_t udp_morph_cursor{0};
  std::uint64_t udp_last_pulse_ms{0};
};

struct FlowKeyHash {
  [[nodiscard]] std::size_t operator()(const pkt::FlowKey& key) const noexcept {
    return static_cast<std::size_t>(pkt::flow_hash(key));
  }
};

// Bounded connection table with activity tracking. Not thread-safe: the daemon
// is single-threaded by design.
class FlowTable {
 public:
  explicit FlowTable(std::size_t max_flows = 4096);

  FlowState& find_or_create(const pkt::FlowKey& key, std::uint64_t now_ms, bool& created);
  FlowState* find(const pkt::FlowKey& key);
  void erase(const pkt::FlowKey& key);

  // Drops flows idle for longer than ttl_ms; returns how many were removed.
  std::size_t evict_expired(std::uint64_t now_ms, std::uint64_t ttl_ms);

  [[nodiscard]] std::size_t size() const {
    return flows_.size();
  }
  [[nodiscard]] std::size_t capacity() const {
    return max_flows_;
  }

  // Flows currently holding packets; used for timeout handling.
  [[nodiscard]] std::vector<FlowState*> collecting();

  // Every flow (used on shutdown to release held packets).
  [[nodiscard]] std::vector<FlowState*> all();

 private:
  void enforce_capacity();

  std::size_t max_flows_;
  std::unordered_map<pkt::FlowKey, FlowState, FlowKeyHash> flows_;
};

}  // namespace kestrel::engine
