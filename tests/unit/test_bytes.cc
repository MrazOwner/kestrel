#include <cstdint>
#include <span>

#include "test_framework.h"
#include "util/bytes.h"

TEST(bytes_load_store) {
  std::uint8_t buffer[4] = {};
  kestrel::bytes::store_be16(buffer, 0x1234);
  CHECK_EQ(buffer[0], 0x12);
  CHECK_EQ(buffer[1], 0x34);
  CHECK_EQ(kestrel::bytes::load_be16(buffer), 0x1234);

  kestrel::bytes::store_be32(buffer, 0xDEADBEEFu);
  CHECK_EQ(buffer[0], 0xDE);
  CHECK_EQ(buffer[3], 0xEF);
  CHECK_EQ(kestrel::bytes::load_be32(buffer), 0xDEADBEEFu);
}

TEST(bytes_bounds_checked) {
  const std::uint8_t raw[2] = {0x01, 0x02};
  const std::span<const std::uint8_t> data(raw, sizeof(raw));

  std::uint16_t value16 = 0;
  CHECK(kestrel::bytes::get_be16(data, 0, value16));
  CHECK_EQ(value16, 0x0102u);
  CHECK(!kestrel::bytes::get_be16(data, 1, value16));

  std::uint32_t value32 = 0;
  CHECK(!kestrel::bytes::get_be32(data, 0, value32));
}
