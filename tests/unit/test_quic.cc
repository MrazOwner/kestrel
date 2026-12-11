#include <cstddef>
#include <cstdint>
#include <vector>

#include "quic/quic.h"
#include "test_framework.h"

namespace {

// Minimal structurally valid QUIC v1 Initial (header + random-looking payload).
std::vector<std::uint8_t> make_initial(std::size_t payload_bytes) {
  std::vector<std::uint8_t> datagram;
  datagram.push_back(0xC0);                       // long header, fixed bit, type=Initial, pn_len=1
  datagram.insert(datagram.end(), {0, 0, 0, 1});  // version 1
  datagram.push_back(8);                          // DCID len
  datagram.insert(datagram.end(), {1, 2, 3, 4, 5, 6, 7, 8});
  datagram.push_back(0);                         // SCID len
  datagram.push_back(0);                         // token len
  const std::size_t length = 1 + payload_bytes;  // packet number + ciphertext
  datagram.push_back(static_cast<std::uint8_t>(0x40u | ((length >> 8u) & 0x3Fu)));
  datagram.push_back(static_cast<std::uint8_t>(length & 0xFFu));
  datagram.push_back(0x01);  // packet number
  datagram.insert(datagram.end(), payload_bytes, 0xAB);
  return datagram;
}

}  // namespace

TEST(quic_detects_and_parses_initial) {
  const auto datagram = make_initial(1200);
  CHECK(kestrel::quic::is_initial(datagram));
  const auto initial = kestrel::quic::parse_initial(datagram);
  CHECK(initial.has_value());
  CHECK_EQ(initial->version, 1u);
  CHECK_EQ(initial->dcid.size(), 8u);
  CHECK_EQ(initial->scid.size(), 0u);
  CHECK_EQ(initial->payload_len, 1u + 1200u);
  CHECK_EQ(initial->packet_len, datagram.size());

  const std::vector<std::uint8_t> not_quic = {0x16, 0x03, 0x01, 0x00, 0x10};
  CHECK(!kestrel::quic::is_initial(not_quic));
  CHECK(!kestrel::quic::parse_initial(not_quic).has_value());
}

TEST(quic_fake_initial_keeps_header_and_replaces_payload) {
  const auto datagram = make_initial(1200);
  const auto real = kestrel::quic::parse_initial(datagram);
  CHECK(real.has_value());

  const std::vector<std::uint8_t> pattern = {0x11, 0x22, 0x33, 0x44};
  const auto fake = kestrel::quic::make_fake_initial(datagram, pattern);
  CHECK(fake.has_value());
  CHECK_EQ(fake->size(), datagram.size());

  // Header (version, CIDs, token, length) is preserved, payload is not.
  CHECK_EQ(kestrel::quic::parse_initial(*fake).value_or(kestrel::quic::Initial{}).packet_len,
           real->packet_len);
  for (std::size_t i = 0; i < real->header_len; ++i) {
    CHECK((*fake)[i] == datagram[i]);
  }
  CHECK((*fake)[real->header_len] == 0x11);
  CHECK((*fake)[real->header_len + 1] == 0x22);

  const auto parsed_fake = kestrel::quic::parse_initial(*fake);
  CHECK(parsed_fake.has_value());
  CHECK_EQ(parsed_fake->dcid, real->dcid);
}

TEST(quic_fake_initial_rejects_non_quic_and_oversized) {
  const std::vector<std::uint8_t> tls = {0x16, 0x03, 0x01, 0x00, 0x10};
  CHECK(!kestrel::quic::make_fake_initial(tls, {}).has_value());

  // 1600 bytes of payload cannot be sent as a single IP packet.
  const auto big = make_initial(1600);
  CHECK(!kestrel::quic::make_fake_initial(big, {}).has_value());
}
