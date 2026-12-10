#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "util/result.h"

namespace kestrel::l7 {

struct RecordSplit {
  std::vector<std::uint8_t> first;
  std::vector<std::uint8_t> second;
};

// Splits one TLS handshake record into two valid records at `split_abs` (an
// offset inside the record bytes, >5 and < size-1): the first keeps the record
// header with the shortened length, the second gets a fresh header carrying the
// remaining bytes. A handshake message may span records, so a real TLS stack
// accepts this; a DPI that only parses the first record sees a truncated
// ClientHello.
[[nodiscard]] Result<RecordSplit> split_tls_record(std::span<const std::uint8_t> record,
                                                   std::size_t split_abs);

}  // namespace kestrel::l7
