#include <cstddef>
#include <cstdint>
#include <vector>

#include "quic/quic.h"
#include "quic/quic_crypto.h"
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

TEST(quic_derives_rfc9001_client_initial_keys) {
  // RFC 9001 Appendix A.1: DCID -> client initial key/iv/hp.
  const std::vector<std::uint8_t> dcid = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
  const auto keys = kestrel::quic::derive_client_keys(dcid);
  CHECK(keys.has_value());
  const auto hex = [](std::span<const std::uint8_t> bytes) {
    static constexpr char k_digits[] = "0123456789abcdef";
    std::string out;
    for (const std::uint8_t byte : bytes) {
      out.push_back(k_digits[byte >> 4u]);
      out.push_back(k_digits[byte & 0x0Fu]);
    }
    return out;
  };
  CHECK_EQ(hex(keys->key), std::string("1f369613dd76d5467730efcbe3b1a22d"));
  CHECK_EQ(hex(keys->iv), std::string("fa044b2f42a3fd3b46fb255c"));
  CHECK_EQ(hex(keys->hp), std::string("9f50449e04a0e810283a1e9933adedd2"));
}

TEST(quic_crypto_fake_initial_roundtrip_extracts_sni) {
  const auto fake = kestrel::quic::build_fake_initial("fake-sni.example");
  CHECK(fake.has_value());
  CHECK(fake->size() >= 1200);
  CHECK(kestrel::quic::is_initial(*fake));

  const auto decrypted = kestrel::quic::decrypt_initial(*fake);
  CHECK(decrypted.has_value());
  CHECK(decrypted->size() > 20);

  const auto sni = kestrel::quic::extract_client_sni(*fake);
  CHECK(sni.has_value());
  CHECK_EQ(*sni, std::string("fake-sni.example"));
}

TEST(quic_crypto_fake_initial_handles_short_and_long_sni) {
  for (const std::string_view name : {"a.io", "very-long-fake-hostname-for-dpi.example"}) {
    const auto fake = kestrel::quic::build_fake_initial(name);
    CHECK(fake.has_value());
    const auto sni = kestrel::quic::extract_client_sni(*fake);
    CHECK(sni.has_value());
    CHECK_EQ(*sni, std::string(name));
  }
}

TEST(quic_crypto_fake_initial_is_realistic_quic_client_hello) {
  const auto fake = kestrel::quic::build_fake_initial("www.youtube.com");
  CHECK(fake.has_value());
  CHECK_EQ(fake->size(), std::size_t(1200));

  const auto initial = kestrel::quic::parse_initial(*fake);
  CHECK(initial.has_value());
  CHECK_EQ(initial->version, std::uint32_t(1));
  CHECK_EQ(initial->dcid.size(), std::size_t(8));
  CHECK(initial->scid.empty());

  const auto hello = kestrel::quic::extract_client_hello(*fake);
  CHECK(hello.has_value());
  CHECK_EQ(hello->sni, std::string("www.youtube.com"));
  CHECK_EQ(hello->alpn, std::string("h3"));
  CHECK(hello->transport_params);
  CHECK(hello->key_share);
  CHECK(!hello->ech);

  // Reference structure of a real QUIC ClientHello: the handshake is a
  // ClientHello (0x01) with a plausible body size, not a tiny stub.
  const auto decrypted = kestrel::quic::decrypt_initial(*fake);
  CHECK(decrypted.has_value());
  CHECK(decrypted->size() >= 200);
  const auto crypto = decrypted->at(0);
  CHECK_EQ(crypto, std::uint8_t(0x06));
}

TEST(quic_crypto_fake_initial_udplen_pads_the_datagram) {
  const auto fake = kestrel::quic::build_fake_initial("www.youtube.com", 1300, "h3");
  CHECK(fake.has_value());
  CHECK_EQ(fake->size(), std::size_t(1300));
  const auto initial = kestrel::quic::parse_initial(*fake);
  CHECK(initial.has_value());
  CHECK_EQ(initial->packet_len, std::size_t(1300));
  const auto hello = kestrel::quic::extract_client_hello(*fake);
  CHECK(hello.has_value());
  CHECK_EQ(hello->sni, std::string("www.youtube.com"));
  CHECK_EQ(hello->alpn, std::string("h3"));
  CHECK(hello->transport_params);
}

TEST(quic_crypto_fake_initial_honours_alpn) {
  const auto fake = kestrel::quic::build_fake_initial("www.youtube.com", 1200, "h3-29");
  CHECK(fake.has_value());
  const auto hello = kestrel::quic::extract_client_hello(*fake);
  CHECK(hello.has_value());
  CHECK_EQ(hello->alpn, std::string("h3-29"));
  CHECK(hello->transport_params);
}

TEST(quic_crypto_rejects_broken_initial) {
  const auto fake = kestrel::quic::build_fake_initial("broken.example");
  CHECK(fake.has_value());
  std::vector<std::uint8_t> corrupted = *fake;
  corrupted[corrupted.size() - 20] =
      static_cast<std::uint8_t>(corrupted[corrupted.size() - 20] ^ 0xFFu);
  CHECK(!kestrel::quic::decrypt_initial(corrupted).has_value());
}
