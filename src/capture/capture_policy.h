#pragma once

#include <cstddef>

namespace kestrel::capture {

// What goes into the capture. The blackbox keeps everything by default (the
// ring bounds memory); the pcapng file can be narrowed to decisions only.
struct CapturePolicy {
  bool capture_egress{true};
  bool capture_ingress{true};
  bool only_decisions{false};
  std::size_t snaplen{262144};

  [[nodiscard]] bool should_record(bool egress, bool has_decision) const;
};

}  // namespace kestrel::capture
