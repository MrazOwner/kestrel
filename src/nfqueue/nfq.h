#pragma once

#include <libnetfilter_queue/libnetfilter_queue.h>

#include <cstdint>
#include <memory>

#include "configs/cfg_model.h"
#include "util/result.h"

namespace kestrel::nfq {

struct NfqStats {
  std::uint64_t egress_seen{0};
  std::uint64_t ingress_seen{0};
  std::uint64_t accepted{0};
  std::uint64_t parsed{0};
  std::uint64_t malformed{0};
  std::uint64_t truncated{0};
};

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
                                                         std::uint32_t queue_maxlen);

  [[nodiscard]] int fd() const;
  [[nodiscard]] const NfqStats& stats() const {
    return stats_;
  }

  // Drains everything currently readable. Call when poll reports POLLIN.
  [[nodiscard]] Result<void> handle_readable();

 private:
  Nfq() = default;

  static int callback(nfq_q_handle* queue, nfgenmsg* message, nfq_data* data, void* user);
  void on_packet(nfq_q_handle* queue, nfq_data* data);

  Result<void> bind_queue(nfq_q_handle** slot, std::uint16_t number, std::uint32_t maxlen);
  void release();

  nfq_handle* handle_{nullptr};
  nfq_q_handle* egress_{nullptr};
  nfq_q_handle* ingress_{nullptr};
  NfqStats stats_{};
  bool trace_enabled_{false};
  unsigned trace_remaining_{0};
};

// Checks that both configured queue numbers can be bound. Used by `kestrel
// doctor`; does not log and cleans up immediately.
[[nodiscard]] Result<void> probe(const cfg::Config& config);

}  // namespace kestrel::nfq
