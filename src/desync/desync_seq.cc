#include "desync/desync_seq.h"

#include <cstdint>

namespace kestrel::desync {

std::uint32_t apply_badseq(std::uint32_t sequence) {
  return sequence - k_badseq_increment;
}

}  // namespace kestrel::desync
