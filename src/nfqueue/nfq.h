#pragma once

#include <libnetfilter_queue/libnetfilter_queue.h>

#include <cstdint>
#include <memory>
#include <unordered_map>
#include <vector>

#include "configs/cfg_model.h"
#include "packets/pkt.h"
#include "util/result.h"

namespace kestrel::nfq {

struct NfqStats {
  std::uint64_t egress_seen{0};
  std::uint64_t ingress_seen{0};
  std::uint64_t accepted{0};
  std::uint64_t dropped{0};
  std::uint64_t held{0};
  std::uint64_t parsed{0};
  std::uint64_t malformed{0};
  std::uint64_t truncated{0};
};

enum class Verdict : std::uint8_t { accept = 0, drop = 1, hold = 2 };

// A decider may return replacement bytes together with `accept`: the packet is
// delivered with its payload replaced (used for TCP seq/ack translation). An
// empty `bytes` means an ordinary accept/drop/hold verdict.
struct Decision {
  Verdict verdict{Verdict::accept};
  std::vector<std::uint8_t> bytes;
};

// Called from the netlink callback for every parsable packet. Returning `hold`
// leaves the packet queued in the kernel until accept(id) is called.
using Decider = Decision (*)(void* user, const pkt::PktView& view, std::uint32_t id, bool egress);

// Owns one netlink handle and both queues (egress + ingress). One file
// descriptor serves both queues, so a single poll loop is enough.
//
// The kernel keeps the callback user pointer for the lifetime of the queue, so
// instances live on the heap (unique_ptr) and are never moved: a by-value
// return from open() would leave the kernel pointing at a destroyed temporary.
class Nfq {
 public:
  ~Nfq();
  Nfq(const Nfq&) = delete;
  Nfq& operator=(const Nfq&) = delete;
  Nfq(Nfq&&) = delete;
  Nfq& operator=(Nfq&&) = delete;

  // Binds config.queues.out and config.queues.in. Phase 1 accepts every packet:
  // the engine hooks in later phases.
  [[nodiscard]] static Result<std::unique_ptr<Nfq>> open(const cfg::Config& config,
                                                         std::uint32_t queue_maxlen,
                                                         Decider decider = nullptr,
                                                         void* user = nullptr);

  [[nodiscard]] int fd() const;
  [[nodiscard]] const NfqStats& stats() const {
    return stats_;
  }

  // Drains everything currently readable. Call when poll reports POLLIN.
  [[nodiscard]] Result<void> handle_readable();

  // Releases one held packet (ACCEPT verdict).
  [[nodiscard]] Result<void> accept(std::uint32_t id);

  // Drops one held packet (used when its replacement bytes were emitted).
  [[nodiscard]] Result<void> drop(std::uint32_t id);

  // Releases all held packets (shutdown path).
  void release_all();

  [[nodiscard]] std::size_t held_count() const {
    return held_.size();
  }

 private:
  Nfq() = default;

  static int callback(nfq_q_handle* queue, nfgenmsg* message, nfq_data* data, void* user);
  void on_packet(nfq_q_handle* queue, nfq_data* data);
  void verdict_accept(nfq_q_handle* queue, std::uint32_t id);

  Result<void> bind_queue(nfq_q_handle** slot, std::uint16_t number, std::uint32_t maxlen);
  void release();

  nfq_handle* handle_{nullptr};
  nfq_q_handle* egress_{nullptr};
  nfq_q_handle* ingress_{nullptr};
  NfqStats stats_{};
  bool trace_enabled_{false};
  unsigned trace_remaining_{0};
  Decider decider_{nullptr};
  void* user_{nullptr};
  std::unordered_map<std::uint32_t, nfq_q_handle*> held_;
  bool hold_overflow_warned_{false};
};

// Checks that both configured queue numbers can be bound. Used by `kestrel
// doctor`; does not log and cleans up immediately.
[[nodiscard]] Result<void> probe(const cfg::Config& config);

}  // namespace kestrel::nfq
