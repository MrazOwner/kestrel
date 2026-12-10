#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "desync/fake_guard.h"
#include "l7/l7_tls.h"
#include "l7/l7_tls_build.h"
#include "packets/pkt.h"
#include "packets/pkt_build.h"
#include "test_framework.h"
#include "tls_test_util.h"

namespace {

constexpr std::size_t k_record_header = 5;
constexpr std::size_t k_handshake_header = 4;

kestrel::l7::ClientHello parse(const std::vector<std::uint8_t>& bytes) {
  return kestrel::l7::parse_client_hello(bytes);
}

// Inserts a 32-byte SessionID (all 0xAB) into a ClientHello and fixes lengths.
std::vector<std::uint8_t> with_session_id(std::vector<std::uint8_t> record) {
  const std::size_t session_id_at = k_record_header + k_handshake_header + 2 + 32;
  record.insert(record.begin() + static_cast<std::ptrdiff_t>(session_id_at) + 1, 32, 0xAB);
  record[session_id_at] = 32;
  const std::uint16_t record_len =
      static_cast<std::uint16_t>((static_cast<unsigned>(record[3]) << 8u) | record[4]);
  const std::uint16_t new_record_len = static_cast<std::uint16_t>(record_len + 32);
  record[3] = static_cast<std::uint8_t>(new_record_len >> 8u);
  record[4] = static_cast<std::uint8_t>(new_record_len & 0xFFu);
  const std::size_t hs_len = (static_cast<std::size_t>(record[6]) << 16u) |
                             (static_cast<std::size_t>(record[7]) << 8u) | record[8];
  const std::size_t new_hs_len = hs_len + 32;
  record[6] = static_cast<std::uint8_t>((new_hs_len >> 16u) & 0xFFu);
  record[7] = static_cast<std::uint8_t>((new_hs_len >> 8u) & 0xFFu);
  record[8] = static_cast<std::uint8_t>(new_hs_len & 0xFFu);
  return record;
}

std::size_t count_ab_run(const std::vector<std::uint8_t>& bytes, std::size_t run) {
  std::size_t best = 0;
  std::size_t current = 0;
  for (const std::uint8_t value : bytes) {
    current = value == 0xAB ? current + 1 : 0;
    best = current > best ? current : best;
  }
  return best >= run ? 1 : 0;
}

}  // namespace

TEST(tls_build_randomizes_client_random_and_keeps_length) {
  const auto real = kestrel::testutil::build_client_hello("split.example");
  const auto built = kestrel::l7::build_fake_client_hello(real, "", false);
  CHECK(built.has_value());
  CHECK_EQ(built->size(), real.size());
  // ClientRandom sits right after record+handshake+legacy_version.
  bool random_changed = false;
  for (std::size_t i = 11; i < 11 + 32; ++i) {
    random_changed = random_changed || ((*built)[i] != real[i]);
  }
  CHECK(random_changed);
  const auto hello = parse(*built);
  CHECK(hello.status == kestrel::l7::HelloStatus::ok);
  CHECK_EQ(hello.sni, std::string("split.example"));
}

TEST(tls_build_replaces_sni_and_recalculates_lengths) {
  const auto real = kestrel::testutil::build_client_hello("a.example");
  const auto built =
      kestrel::l7::build_fake_client_hello(real, "much-longer-fake-host.example", false);
  CHECK(built.has_value());
  CHECK(built->size() > real.size());
  const auto hello = parse(*built);
  CHECK(hello.status == kestrel::l7::HelloStatus::ok);
  CHECK_EQ(hello.sni, std::string("much-longer-fake-host.example"));
  CHECK_EQ(hello.total_length, built->size());

  // Shorter SNI shrinks the record.
  const auto shorter = kestrel::l7::build_fake_client_hello(real, "x.io", false);
  CHECK(shorter.has_value());
  CHECK(shorter->size() < real.size());
  const auto short_hello = parse(*shorter);
  CHECK(short_hello.status == kestrel::l7::HelloStatus::ok);
  CHECK_EQ(short_hello.sni, std::string("x.io"));
}

TEST(tls_build_keeps_or_randomizes_session_id) {
  const auto real = with_session_id(kestrel::testutil::build_client_hello("sid.example"));
  CHECK_EQ(count_ab_run(real, 32), 1u);

  const auto randomized = kestrel::l7::build_fake_client_hello(real, "", false);
  CHECK(randomized.has_value());
  CHECK_EQ(count_ab_run(*randomized, 32), 0u);
  CHECK(parse(*randomized).status == kestrel::l7::HelloStatus::ok);

  const auto duplicated = kestrel::l7::build_fake_client_hello(real, "", true);
  CHECK(duplicated.has_value());
  CHECK_EQ(count_ab_run(*duplicated, 32), 1u);
}

TEST(tls_build_preserves_ech_extension) {
  const auto real = kestrel::testutil::build_client_hello("ech.example", 0, /*ech=*/true);
  const auto built = kestrel::l7::build_fake_client_hello(real, "outer.example", false);
  CHECK(built.has_value());
  const auto hello = parse(*built);
  CHECK(hello.status == kestrel::l7::HelloStatus::ok);
  CHECK(hello.ech);
  CHECK_EQ(hello.sni, std::string("outer.example"));
}

TEST(tls_build_rejects_no_sni_and_truncated_input) {
  const auto no_sni = kestrel::testutil::build_client_hello("");
  const auto failed = kestrel::l7::build_fake_client_hello(no_sni, "fake.example", false);
  CHECK(!failed.has_value());

  const auto real = kestrel::testutil::build_client_hello("trunc.example");
  for (std::size_t cut = 0; cut + 10 < real.size(); cut += 7) {
    const std::span<const std::uint8_t> partial(real.data(), cut);
    CHECK(!kestrel::l7::build_fake_client_hello(partial, "fake.example", false).has_value());
  }
}

TEST(fake_guard_builds_real_ch_with_fake_sni) {
  const auto real = kestrel::testutil::build_client_hello("split.example");
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.sport = 50000;
  spec.dport = 443;
  spec.seq = 1000;
  spec.ack = 1;
  spec.flags = 0x18;
  spec.payload = real;
  const auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());

  kestrel::desync::FakeParams params;
  params.real_ch = true;
  params.sni = "fake.example";
  const auto fake = kestrel::desync::make_fake(*view, params, "split.example", 8, real);
  CHECK(fake.has_value());
  CHECK(fake->layers.find("real-ch") != std::string::npos);
  CHECK_EQ(fake->payload_len, fake->bytes.size() - 20 - 20);

  const auto fake_view = kestrel::pkt::parse(fake->bytes);
  CHECK(fake_view.has_value());
  const auto hello = kestrel::l7::parse_client_hello(fake_view->payload());
  CHECK(hello.status == kestrel::l7::HelloStatus::ok);
  CHECK_EQ(hello.sni, std::string("fake.example"));
}

TEST(tls_build_adds_padding_extension) {
  const auto real = kestrel::testutil::build_client_hello("pad.example");
  // Same-length SNI keeps the arithmetic observable: record grows by 4+pad.
  const auto padded = kestrel::l7::build_fake_client_hello(real, "pad-fake.io", false, 64);
  CHECK(padded.has_value());
  CHECK_EQ(padded->size(), real.size() + 64 + 4);
  const auto hello = parse(*padded);
  CHECK(hello.status == kestrel::l7::HelloStatus::ok);
  CHECK_EQ(hello.sni, std::string("pad-fake.io"));
  CHECK_EQ(hello.total_length, padded->size());
}
