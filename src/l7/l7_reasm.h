#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace kestrel::l7 {

// Bounded, sequence-aware reassembly of the first bytes of a TCP stream. Used
// for the outgoing ClientHello, which may arrive split across segments or as a
// GSO aggregate. In-order and out-of-order/retransmitted data are both accepted;
// a real gap or an overflow is reported as failure so the caller can give up and
// release the packets undesiynced.
class Reasm {
 public:
  static constexpr std::size_t k_max_bytes = std::size_t{16} * 1024;

  void reset();

  // Appends `data` starting at TCP sequence `seq`. Returns false on a gap or
  // when the buffer limit would be exceeded.
  [[nodiscard]] bool append(std::uint32_t seq, std::span<const std::uint8_t> data);

  [[nodiscard]] bool started() const {
    return started_;
  }
  [[nodiscard]] std::uint32_t base_seq() const {
    return base_seq_;
  }
  [[nodiscard]] std::span<const std::uint8_t> bytes() const {
    return buffer_;
  }
  [[nodiscard]] std::size_t size() const {
    return buffer_.size();
  }

 private:
  std::vector<std::uint8_t> buffer_;
  std::uint32_t base_seq_{0};
  bool started_{false};
};

}  // namespace kestrel::l7
