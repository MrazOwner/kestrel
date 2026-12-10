#include <cstddef>
#include <cstdint>
#include <vector>

#include "l7/l7_tls_rec.h"
#include "test_framework.h"
#include "tls_test_util.h"

TEST(tlsrec_splits_one_record_into_two_valid_records) {
  const auto record = kestrel::testutil::build_client_hello("split.example");
  const std::size_t split_at = 60;
  const auto split = kestrel::l7::split_tls_record(record, split_at);
  CHECK(split.has_value());
  CHECK_EQ(split->first.size(), split_at);
  CHECK_EQ(split->second.size(), record.size() - split_at + 5);
  CHECK_EQ(split->first[0], static_cast<std::uint8_t>(22));
  CHECK_EQ(split->second[0], static_cast<std::uint8_t>(22));
  CHECK_EQ(split->first[1], static_cast<std::uint8_t>(3));
  CHECK_EQ(
      static_cast<std::size_t>((static_cast<unsigned>(split->first[3]) << 8u) | split->first[4]),
      split_at - 5);
  CHECK_EQ(
      static_cast<std::size_t>((static_cast<unsigned>(split->second[3]) << 8u) | split->second[4]),
      record.size() - split_at);

  // The handshake bytes are preserved across the two records.
  std::vector<std::uint8_t> combined(split->first.begin() + 5, split->first.end());
  combined.insert(combined.end(), split->second.begin() + 5, split->second.end());
  const std::vector<std::uint8_t> original(record.begin() + 5, record.end());
  CHECK(combined == original);
}

TEST(tlsrec_rejects_bad_input_and_positions) {
  const auto record = kestrel::testutil::build_client_hello("x.example");
  CHECK(!kestrel::l7::split_tls_record(record, 5).has_value());
  CHECK(!kestrel::l7::split_tls_record(record, record.size() - 1).has_value());
  CHECK(!kestrel::l7::split_tls_record(record, 0).has_value());

  std::vector<std::uint8_t> not_tls = record;
  not_tls[0] = 0x17;
  CHECK(!kestrel::l7::split_tls_record(not_tls, 60).has_value());

  std::vector<std::uint8_t> truncated(record.begin(), record.end() - 3);
  CHECK(!kestrel::l7::split_tls_record(truncated, 60).has_value());
}
