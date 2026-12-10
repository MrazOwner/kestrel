#include "desync/fake_guard.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "desync/desync_blob.h"
#include "packets/pkt_build.h"
#include "packets/pkt_ipv4.h"
#include "packets/pkt_ipv6.h"
#include "packets/pkt_tcp.h"
#include "util/bytes.h"
#include "util/rand.h"
#include "util/str.h"

namespace kestrel::desync {

namespace {

constexpr std::uint32_t k_badseq_increment = 10'000;
constexpr std::uint8_t k_tcp_option_md5 = 19;
constexpr std::size_t k_md5_option_len = 18;

void append_layer(std::string& layers, std::string_view layer) {
  if (!layers.empty()) {
    layers.push_back('+');
  }
  layers.append(layer);
}

}  // namespace

Result<ApprovedFake> make_fake(const pkt::PktView& original, const FakeParams& params,
                               std::string_view sni, std::uint8_t default_ttl) {
  if (original.l4 != pkt::L4Proto::tcp) {
    return fail(Err::runtime, "fake: original packet is not TCP");
  }
  const auto tcp = pkt::tcp_parse(original.l4_bytes(), original.l3_len - original.l4_offset);
  if (!tcp) {
    return std::unexpected(tcp.error());
  }

  const bool badsum = params.badsum;
  const bool badseq = params.badseq;
  const bool md5sig = params.md5sig;

  // Declared before the build spec: spec.tcp_options is a span over this array.
  std::array<std::uint8_t, k_md5_option_len> md5_option{};

  pkt::BuildSpec spec;
  spec.version = original.version;
  if (original.version == pkt::IpVersion::v4) {
    const auto src = pkt::ipv4_src(original.bytes);
    const auto dst = pkt::ipv4_dst(original.bytes);
    std::copy(src.begin(), src.end(), spec.src.begin());
    std::copy(dst.begin(), dst.end(), spec.dst.begin());
  } else {
    const auto src = pkt::ipv6_src(original.bytes);
    const auto dst = pkt::ipv6_dst(original.bytes);
    std::copy(src.begin(), src.end(), spec.src.begin());
    std::copy(dst.begin(), dst.end(), spec.dst.begin());
  }

  spec.ttl = params.ttl == 0 ? default_ttl : params.ttl;
  if (spec.ttl == 0) {
    spec.ttl = 8;
  }
  if (spec.ttl > 32) {
    spec.ttl = 32;
  }
  spec.ip_id = rand::u16();
  spec.sport = tcp->src_port;
  spec.dport = tcp->dst_port;
  spec.seq = tcp->seq;
  spec.ack = tcp->ack;
  spec.flags = 0x18;  // PSH|ACK: looks like application data
  spec.window = tcp->window;

  std::string layers = "ttl";
  if (badseq) {
    spec.seq = tcp->seq - k_badseq_increment;
    append_layer(layers, "badseq");
  }

  if (md5sig) {
    md5_option[0] = k_tcp_option_md5;
    md5_option[1] = static_cast<std::uint8_t>(k_md5_option_len);
    rand::fill(std::span<std::uint8_t>(md5_option.data() + 2, k_md5_option_len - 2));
    spec.tcp_options = md5_option;
    append_layer(layers, "md5sig");
  }

  const std::string fake_sni = sni.empty() ? std::string("www.example.com") : std::string(sni);
  const std::vector<std::uint8_t> blob = tls_client_hello(fake_sni);
  spec.payload = blob;

  auto packet = pkt::build_tcp(spec);
  if (!packet) {
    return std::unexpected(packet.error());
  }

  // TTL alone is not treated as a guarantee: force a broken checksum unless a
  // strong drop layer was requested.
  bool broken_checksum = badsum;
  if (!badsum && !badseq && !md5sig) {
    broken_checksum = true;
    append_layer(layers, "auto-badsum");
  }
  if (broken_checksum) {
    const std::size_t ip_header = original.version == pkt::IpVersion::v4 ? 20u : 40u;
    const std::size_t checksum_offset = ip_header + 16;
    if (packet->size() >= checksum_offset + 2) {
      (*packet)[checksum_offset] = static_cast<std::uint8_t>((*packet)[checksum_offset] ^ 0xFFu);
      (*packet)[checksum_offset + 1] =
          static_cast<std::uint8_t>((*packet)[checksum_offset + 1] ^ 0xFFu);
    }
    if (badsum) {
      append_layer(layers, "badsum");
    }
  }

  ApprovedFake approved;
  approved.bytes = std::move(*packet);
  approved.seq = spec.seq;
  approved.payload_len = blob.size();
  approved.ttl = spec.ttl;
  approved.layers = std::move(layers);
  return approved;
}

}  // namespace kestrel::desync
