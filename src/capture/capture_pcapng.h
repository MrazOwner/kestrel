#pragma once

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "util/result.h"

namespace kestrel::capture {

// Minimal pcapng writer for L3 IP packets (LINKTYPE_RAW) with a per-packet
// comment option. No libpcap dependency; buffered so the hot path only appends
// to memory and the daemon flushes between batches.
class PcapngWriter {
 public:
  explicit PcapngWriter(std::string path, std::size_t flush_threshold = std::size_t{64} * 1024);
  ~PcapngWriter();
  PcapngWriter(const PcapngWriter&) = delete;
  PcapngWriter& operator=(const PcapngWriter&) = delete;
  PcapngWriter(PcapngWriter&& other) noexcept;
  PcapngWriter& operator=(PcapngWriter&& other) noexcept;

  [[nodiscard]] Result<void> open();
  [[nodiscard]] Result<void> write_packet(std::span<const std::uint8_t> packet,
                                          std::uint64_t timestamp_us, std::string_view comment);
  [[nodiscard]] Result<void> flush();
  [[nodiscard]] bool is_open() const {
    return file_.is_open();
  }
  [[nodiscard]] std::uint64_t packets_written() const {
    return packets_written_;
  }

 private:
  std::string path_;
  std::size_t flush_threshold_;
  std::ofstream file_;
  std::vector<std::uint8_t> buffer_;
  std::uint64_t packets_written_{0};
};

}  // namespace kestrel::capture
