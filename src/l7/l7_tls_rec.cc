#include "l7/l7_tls_rec.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "util/bytes.h"

namespace kestrel::l7 {

namespace {

constexpr std::size_t k_record_header = 5;

}  // namespace

Result<RecordSplit> split_tls_record(std::span<const std::uint8_t> record, std::size_t split_abs) {
  if (record.size() < k_record_header + 2) {
    return fail(Err::runtime, "tlsrec: record is too short");
  }
  if (record[0] != 22 || record[1] != 3) {
    return fail(Err::runtime, "tlsrec: not a TLS handshake record");
  }
  const std::size_t record_len = bytes::load_be16(record.data() + 3);
  if (record_len + k_record_header != record.size()) {
    return fail(Err::runtime, "tlsrec: record length mismatch");
  }
  if (split_abs <= k_record_header || split_abs >= record.size() - 1) {
    return fail(Err::runtime, "tlsrec: split position is outside the record payload");
  }

  RecordSplit split;
  split.first.assign(record.begin(), record.begin() + static_cast<std::ptrdiff_t>(split_abs));
  bytes::store_be16(split.first.data() + 3,
                    static_cast<std::uint16_t>(split_abs - k_record_header));

  split.second.assign(record.begin(),
                      record.begin() + static_cast<std::ptrdiff_t>(k_record_header));
  split.second.insert(split.second.end(), record.begin() + static_cast<std::ptrdiff_t>(split_abs),
                      record.end());
  bytes::store_be16(split.second.data() + 3, static_cast<std::uint16_t>(record.size() - split_abs));
  return split;
}

}  // namespace kestrel::l7
