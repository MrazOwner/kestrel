#include <algorithm>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "desync/desync_blob.h"
#include "desync/fake_guard.h"
#include "l7/l7_tls.h"
#include "packets/pkt.h"
#include "packets/pkt_build.h"
#include "packets/pkt_tcp.h"
#include "test_framework.h"
#include "util/bytes.h"
#include "util/checksum.h"

namespace {

kestrel::pkt::BuildSpec original_spec(bool ipv6 = false) {
  kestrel::pkt::BuildSpec spec;
  spec.version = ipv6 ? kestrel::pkt::IpVersion::v6 : kestrel::pkt::IpVersion::v4;
  if (ipv6) {
    spec.src = {0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    spec.dst = {0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
  } else {
    spec.src = {10, 0, 0, 1};
    spec.dst = {10, 0, 0, 2};
  }
  spec.ttl = 64;
  spec.ip_id = 100;
  spec.sport = 50000;
  spec.dport = 443;
  spec.seq = 1000;
  spec.ack = 500;
  spec.flags = 0x18;
  spec.window = 65535;
  const std::vector<std::uint8_t> payload(100, 0x41);
  spec.payload = payload;
  return spec;
}

std::vector<std::uint8_t> make_original(bool ipv6 = false) {
  auto spec = original_spec(ipv6);
  const std::vector<std::uint8_t> payload(100, 0x41);
  spec.payload = payload;
  auto packet = kestrel::pkt::build_tcp(spec);
  CHECK(packet.has_value());
  return *packet;
}

bool tcp_checksum_valid(const std::vector<std::uint8_t>& bytes) {
  const auto view = kestrel::pkt::parse(bytes);
  if (!view) {
    return false;
  }
  const auto tcp = kestrel::pkt::tcp_parse(view->l4_bytes(), view->l3_len - view->l4_offset);
  if (!tcp) {
    return false;
  }
  std::vector<std::uint8_t> pseudo;
  if (view->version == kestrel::pkt::IpVersion::v4) {
    pseudo.assign(bytes.begin() + 12, bytes.begin() + 20);
    pseudo.push_back(0);
    pseudo.push_back(6);
    const auto l4_len = static_cast<std::uint16_t>(view->l3_len - view->l4_offset);
    pseudo.push_back(static_cast<std::uint8_t>(l4_len >> 8u));
    pseudo.push_back(static_cast<std::uint8_t>(l4_len & 0xFFu));
  } else {
    pseudo.assign(bytes.begin() + 8, bytes.begin() + 40);
    const std::uint32_t l4_len = static_cast<std::uint32_t>(view->l3_len - view->l4_offset);
    pseudo.push_back(static_cast<std::uint8_t>((l4_len >> 24u) & 0xFFu));
    pseudo.push_back(static_cast<std::uint8_t>((l4_len >> 16u) & 0xFFu));
    pseudo.push_back(static_cast<std::uint8_t>((l4_len >> 8u) & 0xFFu));
    pseudo.push_back(static_cast<std::uint8_t>(l4_len & 0xFFu));
    pseudo.push_back(0);
    pseudo.push_back(0);
    pseudo.push_back(0);
    pseudo.push_back(6);
  }
  std::vector<std::uint8_t> segment(bytes.begin() + static_cast<std::ptrdiff_t>(view->l4_offset),
                                    bytes.begin() + static_cast<std::ptrdiff_t>(view->l3_len));
  segment[16] = 0;
  segment[17] = 0;
  pseudo.insert(pseudo.end(), segment.begin(), segment.end());
  return kestrel::checksum::internet_checksum(pseudo) == tcp->checksum;
}

kestrel::desync::FakeParams fake_params(bool badsum, bool badseq, bool md5sig,
                                        std::uint8_t ttl = 3) {
  kestrel::desync::FakeParams params;
  params.ttl = ttl;
  params.badsum = badsum;
  params.badseq = badseq;
  params.md5sig = md5sig;
  return params;
}

}  // namespace

TEST(fake_guard_sets_layers_and_breaks_checksum) {
  const std::vector<std::uint8_t> original = make_original();
  const auto view = kestrel::pkt::parse(original);
  CHECK(view.has_value());

  const auto step = fake_params(true, true, false);
  const auto fake = kestrel::desync::make_fake(*view, step, "fake.example", 8);
  CHECK(fake.has_value());

  const auto fake_view = kestrel::pkt::parse(fake->bytes);
  CHECK(fake_view.has_value());
  CHECK_EQ(fake_view->ttl, 3);
  CHECK(!tcp_checksum_valid(fake->bytes));

  const auto tcp =
      kestrel::pkt::tcp_parse(fake_view->l4_bytes(), fake_view->l3_len - fake_view->l4_offset);
  CHECK(tcp.has_value());
  CHECK_EQ(tcp->seq, 1000u - 10000u);  // out-of-window sequence
  CHECK_EQ(tcp->src_port, 50000);
  CHECK_EQ(tcp->dst_port, 443);
  CHECK(fake->layers.find("badseq") != std::string::npos);
  CHECK(fake->layers.find("badsum") != std::string::npos);

  const auto hello = kestrel::l7::parse_client_hello(fake_view->payload());
  CHECK(hello.status == kestrel::l7::HelloStatus::ok);
  CHECK_EQ(hello.sni, std::string("fake.example"));
}

TEST(fake_guard_md5_option_is_present) {
  const std::vector<std::uint8_t> original = make_original();
  const auto view = kestrel::pkt::parse(original);
  CHECK(view.has_value());

  const auto step = fake_params(false, false, true);
  const auto fake = kestrel::desync::make_fake(*view, step, "fake.example", 8);
  CHECK(fake.has_value());

  const auto fake_view = kestrel::pkt::parse(fake->bytes);
  CHECK(fake_view.has_value());
  const auto tcp =
      kestrel::pkt::tcp_parse(fake_view->l4_bytes(), fake_view->l3_len - fake_view->l4_offset);
  CHECK(tcp.has_value());
  CHECK(tcp->has_md5);
  CHECK(tcp->header_len > 20);
  CHECK(tcp_checksum_valid(fake->bytes));  // MD5 is the drop layer here
  CHECK(fake->layers.find("md5sig") != std::string::npos);
}

TEST(fake_guard_forces_badsum_when_no_strong_layer) {
  const std::vector<std::uint8_t> original = make_original();
  const auto view = kestrel::pkt::parse(original);
  CHECK(view.has_value());

  const auto step = fake_params(false, false, false);  // TTL only
  const auto fake = kestrel::desync::make_fake(*view, step, "fake.example", 8);
  CHECK(fake.has_value());
  CHECK(!tcp_checksum_valid(fake->bytes));
  CHECK(fake->layers.find("auto-badsum") != std::string::npos);
}

TEST(fake_guard_works_for_ipv6) {
  const std::vector<std::uint8_t> original = make_original(true);
  const auto view = kestrel::pkt::parse(original);
  CHECK(view.has_value());

  const auto step = fake_params(true, false, false);
  const auto fake = kestrel::desync::make_fake(*view, step, "v6.example", 8);
  CHECK(fake.has_value());
  const auto fake_view = kestrel::pkt::parse(fake->bytes);
  CHECK(fake_view.has_value());
  CHECK(fake_view->version == kestrel::pkt::IpVersion::v6);
  CHECK_EQ(fake_view->ttl, 3);
  CHECK(!tcp_checksum_valid(fake->bytes));
}

TEST(fake_guard_rejects_non_tcp) {
  kestrel::pkt::BuildSpec spec;
  spec.version = kestrel::pkt::IpVersion::v4;
  spec.src = {10, 0, 0, 1};
  spec.dst = {10, 0, 0, 2};
  spec.sport = 50000;
  spec.dport = 53;
  const std::vector<std::uint8_t> payload = {0xde, 0xad};
  spec.payload = payload;
  const auto packet = kestrel::pkt::build_udp(spec);
  CHECK(packet.has_value());
  const auto view = kestrel::pkt::parse(*packet);
  CHECK(view.has_value());
  const auto fake = kestrel::desync::make_fake(*view, fake_params(false, false, false), "x", 8);
  CHECK(!fake.has_value());
}

TEST(fake_guard_inherits_default_ttl) {
  const std::vector<std::uint8_t> original = make_original();
  const auto view = kestrel::pkt::parse(original);
  CHECK(view.has_value());
  const auto step = fake_params(true, false, false, /*ttl=*/0);
  const auto fake = kestrel::desync::make_fake(*view, step, "inherit.example", 5);
  CHECK(fake.has_value());
  CHECK_EQ(fake->ttl, 5);
}

TEST(desync_blob_is_a_valid_client_hello) {
  const auto blob = kestrel::desync::tls_client_hello("blob.example");
  const auto hello = kestrel::l7::parse_client_hello(blob);
  CHECK(hello.status == kestrel::l7::HelloStatus::ok);
  CHECK_EQ(hello.sni, std::string("blob.example"));
  CHECK_EQ(hello.total_length, blob.size());
}

TEST(fake_guard_ipid_mimics_the_client_sequence) {
  const std::vector<std::uint8_t> original = make_original();
  const auto view = kestrel::pkt::parse(original);
  CHECK(view.has_value());
  const auto tcp = kestrel::pkt::tcp_parse(view->l4_bytes(), view->l3_len - view->l4_offset);
  CHECK(tcp.has_value());

  kestrel::desync::FakeParams params;
  params.ipid = true;
  const auto fake = kestrel::desync::make_fake(*view, params, "ipid.example", 8);
  CHECK(fake.has_value());
  const auto fake_view = kestrel::pkt::parse(fake->bytes);
  CHECK(fake_view.has_value());
  CHECK_EQ(fake_view->ip_id, static_cast<std::uint16_t>(tcp->seq & 0xFFFFu));
  CHECK(fake->layers.find("ipid") != std::string::npos);
  CHECK(fake->layers.find("auto-badsum") != std::string::npos);
}

TEST(fake_guard_adds_ipv6_hop_by_hop_header) {
  const std::vector<std::uint8_t> original = make_original(true);
  const auto view = kestrel::pkt::parse(original);
  CHECK(view.has_value());
  kestrel::desync::FakeParams params;
  params.hopbyhop = true;
  const auto fake = kestrel::desync::make_fake(*view, params, "hbh.example", 8);
  CHECK(fake.has_value());
  CHECK(fake->layers.find("hopbyhop") != std::string::npos);
  CHECK_EQ(fake->bytes[6], static_cast<std::uint8_t>(0));   // hop-by-hop extension
  CHECK_EQ(fake->bytes[40], static_cast<std::uint8_t>(6));  // next: TCP
  CHECK_EQ(kestrel::bytes::load_be16(fake->bytes.data() + 4),
           static_cast<std::uint16_t>(fake->bytes.size() - 40));
}

TEST(fake_guard_adds_two_ipv6_extension_headers) {
  const std::vector<std::uint8_t> original = make_original(true);
  const auto view = kestrel::pkt::parse(original);
  CHECK(view.has_value());
  kestrel::desync::FakeParams params;
  params.hopbyhop2 = true;
  const auto fake = kestrel::desync::make_fake(*view, params, "hbh2.example", 8);
  CHECK(fake.has_value());
  CHECK(fake->layers.find("hopbyhop2") != std::string::npos);
  CHECK_EQ(fake->bytes[6], static_cast<std::uint8_t>(0));    // hop-by-hop first
  CHECK_EQ(fake->bytes[40], static_cast<std::uint8_t>(60));  // destination options
  CHECK_EQ(fake->bytes[48], static_cast<std::uint8_t>(6));   // next: TCP
  CHECK_EQ(kestrel::bytes::load_be16(fake->bytes.data() + 4),
           static_cast<std::uint16_t>(fake->bytes.size() - 40));
}

TEST(fake_guard_ts_layer_adds_old_timestamp_option) {
  const std::vector<std::uint8_t> original = make_original();
  const auto view = kestrel::pkt::parse(original);
  CHECK(view.has_value());
  kestrel::desync::FakeParams params;
  params.ts = true;
  const auto fake = kestrel::desync::make_fake(*view, params, "ts.example", 8);
  CHECK(fake.has_value());
  CHECK(fake->layers.find("ts") != std::string::npos);
  const auto fake_view = kestrel::pkt::parse(fake->bytes);
  CHECK(fake_view.has_value());
  const auto tcp =
      kestrel::pkt::tcp_parse(fake_view->l4_bytes(), fake_view->l3_len - fake_view->l4_offset);
  CHECK(tcp.has_value());
  CHECK(tcp->has_timestamps);
  CHECK_EQ(tcp->tsval, 1u);  // original has no timestamp: sentinel old value
}

TEST(fake_guard_datanoack_and_badack_shift_the_header) {
  const std::vector<std::uint8_t> original = make_original();
  const auto view = kestrel::pkt::parse(original);
  CHECK(view.has_value());
  const auto orig_tcp = kestrel::pkt::tcp_parse(view->l4_bytes(), view->l3_len - view->l4_offset);
  CHECK(orig_tcp.has_value());

  kestrel::desync::FakeParams params;
  params.datanoack = true;
  params.badack = true;
  const auto fake = kestrel::desync::make_fake(*view, params, "ack.example", 8);
  CHECK(fake.has_value());
  CHECK(fake->layers.find("datanoack") != std::string::npos);
  CHECK(fake->layers.find("badack") != std::string::npos);
  const auto fake_view = kestrel::pkt::parse(fake->bytes);
  CHECK(fake_view.has_value());
  const auto tcp =
      kestrel::pkt::tcp_parse(fake_view->l4_bytes(), fake_view->l3_len - fake_view->l4_offset);
  CHECK(tcp.has_value());
  CHECK(!kestrel::pkt::has_flag(tcp->flags, kestrel::pkt::TcpFlag::ack));
  CHECK_EQ(tcp->ack, orig_tcp->ack - 10'000u);
}

TEST(fake_guard_uses_custom_pattern_payload) {
  const std::vector<std::uint8_t> original = make_original();
  const auto view = kestrel::pkt::parse(original);
  CHECK(view.has_value());
  kestrel::desync::FakeParams params;
  params.pattern = {0xAA, 0xBB, 0xCC};
  const auto fake = kestrel::desync::make_fake(*view, params, "pattern.example", 8);
  CHECK(fake.has_value());
  CHECK(fake->layers.find("pattern") != std::string::npos);
  const auto fake_view = kestrel::pkt::parse(fake->bytes);
  CHECK(fake_view.has_value());
  CHECK_EQ(fake_view->payload_len, 3u);
  CHECK_EQ(fake_view->payload()[0], static_cast<std::uint8_t>(0xAA));
  CHECK_EQ(fake_view->payload()[2], static_cast<std::uint8_t>(0xCC));
}

TEST(fake_guard_explicit_tcp_flags) {
  const std::vector<std::uint8_t> original = make_original();
  const auto view = kestrel::pkt::parse(original);
  CHECK(view.has_value());
  kestrel::desync::FakeParams params;
  params.flags_unset = 0x0010u;  // ACK
  params.flags_set = 0x0020u;    // URG
  const auto fake = kestrel::desync::make_fake(*view, params, "flags.example", 8);
  CHECK(fake.has_value());
  CHECK(fake->layers.find("tcp-flags") != std::string::npos);
  const auto fake_view = kestrel::pkt::parse(fake->bytes);
  CHECK(fake_view.has_value());
  const auto tcp =
      kestrel::pkt::tcp_parse(fake_view->l4_bytes(), fake_view->l3_len - fake_view->l4_offset);
  CHECK(tcp.has_value());
  CHECK(!kestrel::pkt::has_flag(tcp->flags, kestrel::pkt::TcpFlag::ack));
  CHECK(kestrel::pkt::has_flag(tcp->flags, kestrel::pkt::TcpFlag::urg));
}
