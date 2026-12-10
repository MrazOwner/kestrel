#include "capture/capture_policy.h"

#include <cstddef>

namespace kestrel::capture {

bool CapturePolicy::should_record(bool egress, bool has_decision) const {
  if (egress && !capture_egress) {
    return false;
  }
  if (!egress && !capture_ingress) {
    return false;
  }
  if (only_decisions && !has_decision) {
    return false;
  }
  return true;
}

}  // namespace kestrel::capture
