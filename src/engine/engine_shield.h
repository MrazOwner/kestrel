#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "packets/pkt.h"
#include "packets/pkt_flow.h"

namespace kestrel::engine {

// Remembers fakes that were sent on the wire. Two jobs:
//   * drop inbound RST/ICMP that the server (or DPI) sends because of a fake,
//     so the real connection is not torn down;
//   * detect the opposite: an ACK that proves a fake reached the server.
class Shield {
 public:
  struct Expectation {
    pkt::FlowKey key;  // client -> server
    std::uint32_t seq{0};
    std::size_t length{0};
    std::uint64_t expires_ms{0};
  };

  explicit Shield(std::size_t max_entries = 4096);

  void arm(const pkt::FlowKey& key, std::uint32_t fake_seq, std::size_t length,
           std::uint64_t now_ms, std::uint64_t ttl_ms = 2000);

  // True when this inbound packet must be dropped (RST or ICMP related to a
  // recent fake).
  [[nodiscard]] bool should_drop(const pkt::PktView& view, std::uint64_t now_ms);

  // True when an inbound ACK acknowledges the fake's sequence range.
  [[nodiscard]] bool leak_detected(const pkt::PktView& view);

  void expire(std::uint64_t now_ms);

  [[nodiscard]] std::size_t size() const {
    return entries_.size();
  }

 private:
  std::vector<Expectation> entries_;
  std::size_t max_entries_;
};

}  // namespace kestrel::engine
