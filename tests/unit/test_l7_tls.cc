#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "l7/l7.h"
#include "l7/l7_tls.h"
#include "test_framework.h"
#include "tls_test_util.h"

TEST(tls_parse_client_hello_with_sni) {
  const auto stream = kestrel::testutil::build_client_hello("example.com");
  const auto hello = kestrel::l7::parse_client_hello(stream);
  CHECK(hello.status == kestrel::l7::HelloStatus::ok);
  CHECK_EQ(hello.sni, std::string("example.com"));
  CHECK(!hello.ech);
  CHECK_EQ(hello.total_length, stream.size());
  // sni_offset must point exactly at the host name bytes.
  CHECK(hello.sni_offset + hello.sni.size() <= stream.size());
  CHECK(std::equal(hello.sni.begin(), hello.sni.end(),
                   stream.begin() + static_cast<std::ptrdiff_t>(hello.sni_offset)));
}

TEST(tls_parse_client_hello_with_padding) {
  const auto stream = kestrel::testutil::build_client_hello("cdn.example.org", 1024);
  CHECK(stream.size() > 1000);
  const auto hello = kestrel::l7::parse_client_hello(stream);
  CHECK(hello.status == kestrel::l7::HelloStatus::ok);
  CHECK_EQ(hello.sni, std::string("cdn.example.org"));
}

TEST(tls_parse_reports_need_more_then_ok) {
  const auto stream = kestrel::testutil::build_client_hello("split.example");
  for (std::size_t available = 0; available < stream.size(); ++available) {
    const auto hello =
        kestrel::l7::parse_client_hello(std::span<const std::uint8_t>(stream.data(), available));
    CHECK(hello.status == kestrel::l7::HelloStatus::need_more);
    if (available >= 5) {
      CHECK_EQ(hello.needed, stream.size());
    }
  }
  const auto full = kestrel::l7::parse_client_hello(stream);
  CHECK(full.status == kestrel::l7::HelloStatus::ok);
  CHECK_EQ(full.sni, std::string("split.example"));
}

TEST(tls_parse_detects_ech) {
  const auto stream = kestrel::testutil::build_client_hello("", 0, /*ech=*/true);
  const auto hello = kestrel::l7::parse_client_hello(stream);
  CHECK(hello.status == kestrel::l7::HelloStatus::ok);
  CHECK(hello.ech);
  CHECK(hello.sni.empty());
}

TEST(tls_parse_rejects_bad_framing) {
  auto stream = kestrel::testutil::build_client_hello("example.com");
  CHECK(kestrel::l7::parse_client_hello({}).status == kestrel::l7::HelloStatus::need_more);

  auto wrong_type = stream;
  wrong_type[0] = 23;  // application data, not handshake
  CHECK(kestrel::l7::parse_client_hello(wrong_type).status == kestrel::l7::HelloStatus::malformed);

  auto wrong_version = stream;
  wrong_version[1] = 2;
  CHECK(kestrel::l7::parse_client_hello(wrong_version).status ==
        kestrel::l7::HelloStatus::malformed);

  auto bad_handshake_length = stream;
  bad_handshake_length[3] = 0xFF;
  bad_handshake_length[4] = 0xFF;
  CHECK(kestrel::l7::parse_client_hello(bad_handshake_length).status ==
        kestrel::l7::HelloStatus::malformed);

  // Corrupt the SNI extension length so it overruns the extensions block:
  // record(5) + handshake header(4) + CH prefix(2+32+1+2+4+1+1) + ext length(2).
  auto bad_extension_length = stream;
  const std::size_t ext_header = 5 + 4 + 2 + 32 + 1 + 4 + 1 + 1 + 2;
  bad_extension_length[ext_header + 4] = 0xFF;
  bad_extension_length[ext_header + 5] = 0xFF;
  CHECK(kestrel::l7::parse_client_hello(bad_extension_length).status ==
        kestrel::l7::HelloStatus::malformed);
}

TEST(l7_classify_payloads) {
  const auto tls = kestrel::testutil::build_client_hello("example.com");
  CHECK(kestrel::l7::classify(tls) == kestrel::l7::Proto::tls);

  const std::vector<std::uint8_t> http = {'G', 'E', 'T', ' ', '/', ' ', 'H',
                                          'T', 'T', 'P', '/', '1', '.', '1'};
  CHECK(kestrel::l7::classify(http) == kestrel::l7::Proto::http);

  const std::vector<std::uint8_t> binary = {0x00, 0x01, 0x02, 0x03, 0x04};
  CHECK(kestrel::l7::classify(binary) == kestrel::l7::Proto::unknown);
  CHECK(kestrel::l7::classify({}) == kestrel::l7::Proto::unknown);
}

TEST(l7_parse_http_host) {
  const std::string request =
      "GET /index.html HTTP/1.1\r\nHost: Example.COM\r\nUser-Agent: kestrel-test\r\n\r\n";
  const std::span<const std::uint8_t> payload(reinterpret_cast<const std::uint8_t*>(request.data()),
                                              request.size());
  const auto host = kestrel::l7::parse_http_host(payload);
  CHECK(host.has_value());
  CHECK_EQ(host->host, std::string("Example.COM"));
  CHECK(host->offset > 0);
  CHECK_EQ(payload[host->offset], static_cast<std::uint8_t>('E'));
}

TEST(l7_parse_http_host_requires_complete_headers) {
  const std::string partial = "GET / HTTP/1.1\r\nHost: example.com\r\n";
  const std::span<const std::uint8_t> payload(reinterpret_cast<const std::uint8_t*>(partial.data()),
                                              partial.size());
  CHECK(!kestrel::l7::parse_http_host(payload).has_value());
}
