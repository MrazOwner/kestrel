#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>

#include "capture/capture_pcapng.h"
#include "capture/capture_policy.h"
#include "capture/capture_ring.h"
#include "engine/engine_explain.h"
#include "util/result.h"

namespace kestrel::capture {

struct CaptureConfig {
  std::string pcap_path;
  std::size_t ring_capacity{256};
  CapturePolicy policy;
};

// Diagnostics facade: annotated pcapng on disk plus an in-memory blackbox ring
// that can be dumped to JSONL on SIGUSR2 or shutdown. Opt-in, never in the
// default path; writing is buffered and flushed between nfqueue batches.
class Capture {
 public:
  Capture(CaptureConfig config, PcapngWriter writer);

  [[nodiscard]] static Result<std::unique_ptr<Capture>> open(CaptureConfig config);

  void on_packet(std::span<const std::uint8_t> bytes, bool egress,
                 const std::optional<engine::Explanation>& decision, std::uint64_t timestamp_us);

  [[nodiscard]] Result<void> flush();
  [[nodiscard]] Result<void> dump_blackbox(const std::string& path) const;

  [[nodiscard]] const std::string& pcap_path() const {
    return config_.pcap_path;
  }
  [[nodiscard]] std::uint64_t packets_written() const {
    return writer_.packets_written();
  }
  [[nodiscard]] std::size_t ring_size() const {
    return ring_.size();
  }

 private:
  CaptureConfig config_;
  PcapngWriter writer_;
  CaptureRing ring_;
  bool failed_{false};
};

}  // namespace kestrel::capture
