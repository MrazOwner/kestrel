#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "l7/l7_reasm.h"
#include "test_framework.h"

namespace {

std::span<const std::uint8_t> slice(const std::vector<std::uint8_t>& data, std::size_t offset,
                                    std::size_t length) {
  return std::span<const std::uint8_t>(data.data() + offset, length);
}

}  // namespace

TEST(reasm_joins_in_order_segments) {
  const std::vector<std::uint8_t> stream = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
  kestrel::l7::Reasm reasm;
  CHECK(reasm.append(1000, slice(stream, 0, 4)));
  CHECK(reasm.append(1004, slice(stream, 4, 3)));
  CHECK(reasm.append(1007, slice(stream, 7, 3)));
  CHECK_EQ(reasm.size(), stream.size());
  CHECK_EQ(reasm.base_seq(), 1000u);
  const auto joined = reasm.bytes();
  CHECK(std::equal(joined.begin(), joined.end(), stream.begin()));
}

TEST(reasm_ignores_fully_retransmitted_data) {
  const std::vector<std::uint8_t> stream = {1, 2, 3, 4, 5, 6, 7, 8};
  kestrel::l7::Reasm reasm;
  CHECK(reasm.append(100, slice(stream, 0, 4)));
  CHECK(reasm.append(100, slice(stream, 0, 4)));  // exact retransmit
  CHECK(reasm.append(100, slice(stream, 0, 2)));  // old prefix
  CHECK_EQ(reasm.size(), 4u);
  CHECK(reasm.append(104, slice(stream, 4, 4)));
  CHECK_EQ(reasm.size(), 8u);
}

TEST(reasm_appends_overlapping_tail) {
  const std::vector<std::uint8_t> stream = {1, 2, 3, 4, 5, 6, 7, 8};
  kestrel::l7::Reasm reasm;
  CHECK(reasm.append(100, slice(stream, 0, 5)));
  // Overlaps the last two bytes, extends the stream.
  CHECK(reasm.append(103, slice(stream, 3, 5)));
  CHECK_EQ(reasm.size(), 8u);
  CHECK(std::equal(reasm.bytes().begin(), reasm.bytes().end(), stream.begin()));
}

TEST(reasm_reports_gap) {
  const std::vector<std::uint8_t> stream = {1, 2, 3, 4, 5, 6, 7, 8};
  kestrel::l7::Reasm reasm;
  CHECK(reasm.append(100, slice(stream, 0, 3)));
  CHECK(!reasm.append(110, slice(stream, 3, 5)));  // missing bytes 103..109
  CHECK_EQ(reasm.size(), 3u);
}

TEST(reasm_enforces_limit) {
  const std::vector<std::uint8_t> chunk(kestrel::l7::Reasm::k_max_bytes, 0xAB);
  kestrel::l7::Reasm reasm;
  CHECK(reasm.append(1, chunk));
  const std::vector<std::uint8_t> extra = {1};
  CHECK(!reasm.append(static_cast<std::uint32_t>(1 + chunk.size()), extra));
  CHECK_EQ(reasm.size(), kestrel::l7::Reasm::k_max_bytes);
}

TEST(reasm_reset_clears_state) {
  const std::vector<std::uint8_t> data = {1, 2, 3};
  kestrel::l7::Reasm reasm;
  CHECK(reasm.append(7, data));
  reasm.reset();
  CHECK(!reasm.started());
  CHECK_EQ(reasm.size(), 0u);
  CHECK(reasm.append(42, data));
  CHECK_EQ(reasm.base_seq(), 42u);
}
