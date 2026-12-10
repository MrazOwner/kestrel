#include "capture/capture.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>

#include <fstream>

#include "capture/capture_annotate.h"

namespace kestrel::capture {

Capture::Capture(CaptureConfig config, PcapngWriter writer)
    : config_(std::move(config)), writer_(std::move(writer)), ring_(config_.ring_capacity) {}

Result<std::unique_ptr<Capture>> Capture::open(CaptureConfig config) {
  if (config.pcap_path.empty()) {
    return fail(Err::io, "capture: empty pcap path");
  }
  PcapngWriter writer(config.pcap_path);
  const auto opened = writer.open();
  if (!opened) {
    return std::unexpected(opened.error());
  }
  return std::make_unique<Capture>(std::move(config), std::move(writer));
}

void Capture::on_packet(std::span<const std::uint8_t> bytes, bool egress,
                        const std::optional<engine::Explanation>& decision,
                        std::uint64_t timestamp_us) {
  const bool has_decision = decision.has_value();
  if (!config_.policy.should_record(egress, has_decision)) {
    return;
  }

  std::string comment;
  if (has_decision) {
    comment = annotate(egress, *decision);
  } else {
    comment = annotate(egress, "packet without decision");
  }

  if (!failed_) {
    const auto written = writer_.write_packet(bytes, timestamp_us, comment);
    if (!written) {
      failed_ = true;  // keep serving traffic; diagnostics degrade gracefully
    }
  }

  CaptureEvent event;
  event.timestamp_us = timestamp_us;
  event.egress = egress;
  event.has_decision = has_decision;
  if (has_decision) {
    event.decision = *decision;
  }
  event.comment = comment;
  const std::size_t limit =
      config_.policy.snaplen < bytes.size() ? config_.policy.snaplen : bytes.size();
  event.packet.assign(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(limit));
  ring_.push(std::move(event));
}

Result<void> Capture::flush() {
  return writer_.flush();
}

Result<void> Capture::dump_blackbox(const std::string& path) const {
  std::ofstream file(path, std::ios::binary | std::ios::trunc);
  if (!file.is_open()) {
    return fail(Err::io, "capture: cannot write blackbox to " + path);
  }
  const std::string jsonl = ring_.to_jsonl(0);
  file.write(jsonl.data(), static_cast<std::streamsize>(jsonl.size()));
  if (!file) {
    return fail(Err::io, "capture: short blackbox write to " + path);
  }
  return {};
}

}  // namespace kestrel::capture
