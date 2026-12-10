#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "packets/pkt_build.h"
#include "packets/pkt_tcp.h"
#include "test_framework.h"
#include "util/bytes.h"
#include "util/checksum.h"

namespace {

// Independent reference implementation: deliberately written differently from
// the production code so a shared bug is unlikely.
std::uint32_t reference_sum(std::span<const std::uint8_t> data) {
  std::uint32_t sum = 0;
  for (std::size_t i = 0; i < data.size(); i += 2) {
    const std::uint32_t high = data[i];
    const std::uint32_t low = (i + 1 < data.size()) ? data[i + 1] : 0;
    sum += (high << 8u) | low;
  }
  return sum;
}

std::uint16_t reference_checksum(std::span<const std::uint8_t> data) {
  std::uint32_t sum = reference_sum(data);
  while ((sum >> 16u) != 0) {
    sum = (sum & 0xFFFFu) + (sum >> 16u);
  }
  return static_cast<std::uint16_t>(~sum & 0xFFFFu);
}

std::vector<std::uint8_t> pattern(std::size_t size) {
  std::vector<std::uint8_t> data(size);
  for (std::size_t i = 0; i < size; ++i) {
    data[i] = static_cast<std::uint8_t>((i * 37u + 11u) & 0xFFu);
  }
  return data;
}

}  // namespace

TEST(checksum_matches_reference_for_all_lengths) {
  for (std::size_t size = 0; size <= 40; ++size) {
    const auto data = pattern(size);
    CHECK_EQ(kestrel::checksum::internet_checksum(data), reference_checksum(data));
    CHECK_EQ(kestrel::checksum::sum_bytes(data), reference_sum(data));
  }
}

TEST(checksum_folds_carries) {
  const std::vector<std::uint8_t> data = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
  const std::uint16_t value = kestrel::checksum::internet_checksum(data);
  CHECK_EQ(value, reference_checksum(data));
}

TEST(checksum_of_header_with_checksum_folds_to_ffff) {
  std::vector<std::uint8_t> header(20, 0);
  header[0] = 0x45;
  header[8] = 64;
  header[9] = 6;
  for (std::size_t i = 12; i < 16; ++i) {
    header[i] = static_cast<std::uint8_t>(10 + i);
  }
  for (std::size_t i = 16; i < 20; ++i) {
    header[i] = static_cast<std::uint8_t>(20 + i);
  }
  kestrel::bytes::store_be16(header.data() + 10, 0);
  const std::uint16_t sum = kestrel::checksum::internet_checksum(header);
  kestrel::bytes::store_be16(header.data() + 10, sum);
  CHECK_EQ(kestrel::checksum::sum_bytes(header), 0xFFFFu);
}

TEST(checksum_transport_matches_stored_tcp_checksum) {
  const std::vector<std::uint8_t> payload = pattern(57);
  const kestrel::pkt::BuildSpec spec{.version = kestrel::pkt::IpVersion::v4,
                                     .src = {10, 0, 0, 1},
                                     .dst = {10, 0, 0, 2},
                                     .ttl = 64,
                                     .ip_id = 1,
                                     .sport = 12345,
                                     .dport = 443,
                                     .seq = 1000,
                                     .ack = 0,
                                     .flags = 0x02,
                                     .window = 65535,
                                     .payload = payload,
                                     .tcp_options = {}};
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());

  const std::span<const std::uint8_t> bytes(packet->data(), packet->size());
  const auto tcp = kestrel::pkt::tcp_parse(bytes.subspan(20), bytes.size() - 20);
  CHECK(tcp.has_value());

  std::vector<std::uint8_t> segment(bytes.begin() + 20, bytes.end());
  kestrel::bytes::store_be16(segment.data() + 16, 0);

  std::uint32_t sum = 0;
  const std::span<const std::uint8_t> src(bytes.data() + 12, 4);
  const std::span<const std::uint8_t> dst(bytes.data() + 16, 4);
  sum += reference_sum(src);
  sum += reference_sum(dst);
  sum += 6u;
  sum += static_cast<std::uint32_t>(segment.size());
  sum += reference_sum(segment);
  while ((sum >> 16u) != 0) {
    sum = (sum & 0xFFFFu) + (sum >> 16u);
  }
  CHECK_EQ(tcp->checksum, static_cast<std::uint16_t>(~sum & 0xFFFFu));
}

TEST(checksum_validates_tcp_checksums_for_the_response_filter) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.sport = 50000;
  spec.dport = 443;
  spec.seq = 100;
  spec.ack = 200;
  spec.flags = 0x18;
  const std::vector<std::uint8_t> payload = {1, 2, 3, 4};
  spec.payload = payload;
  auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  CHECK(kestrel::checksum::tcp_checksum_valid(*packet));

  (*packet)[36] = static_cast<std::uint8_t>((*packet)[36] ^ 0xFFu);  // TCP checksum byte
  CHECK(!kestrel::checksum::tcp_checksum_valid(*packet));
}
