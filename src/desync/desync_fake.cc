#include "desync/desync_fake.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <span>
#include <utility>
#include "desync/desync_blob.h"
#include "desync/desync_checksum.h"
#include "desync/desync_ipopt.h"
#include "desync/desync_md5.h"
#include "desync/desync_seq.h"
#include "desync/desync_ttl.h"
#include "l7/l7_tls_build.h"
#include "packets/pkt_build.h"
#include "packets/pkt_ipv4.h"
#include "packets/pkt_ipv6.h"
#include "packets/pkt_tcp.h"
#include "util/rand.h"
#include "util/str.h"

namespace kestrel::desync {

namespace {

// A raw IP packet larger than the path MTU cannot be sent with IP_HDRINCL+DF:
// the kernel returns EMSGSIZE, our transactional executor then abandons the
// whole plan (split included), and no desync happens at all. Real ClientHellos
// are often ~2 KB, so a fake must stay below a safe MSS.
constexpr std::size_t k_max_fake_payload = 1200;

void append_layer(std::string& layers, std::string_view layer) {
  if (!layers.empty()) {
    layers.push_back('+');
  }
  layers.append(layer);
}

}  // namespace

Result<ApprovedFake> build_fake(const pkt::PktView& original, const FakeParams& params,
                                std::string_view sni, std::uint8_t default_ttl,
                                std::span<const std::uint8_t> real_ch) {
  if (original.l4 != pkt::L4Proto::tcp) {
    return fail(Err::runtime, "fake: original packet is not TCP");
  }
  const auto tcp = pkt::tcp_parse(original.l4_bytes(), original.l3_len - original.l4_offset);
  if (!tcp) {
    return std::unexpected(tcp.error());
  }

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

  spec.ttl = resolve_fake_ttl(params.ttl, default_ttl);
  spec.ip_id = rand::u16();
  std::string layers = "ttl";
  if (params.ipid && original.version == pkt::IpVersion::v4) {
    spec.ip_id = ip_id_for_sequence(tcp->seq);
    append_layer(layers, "ipid");
  }
  spec.sport = tcp->src_port;
  spec.dport = tcp->dst_port;
  spec.seq = tcp->seq;
  spec.ack = tcp->ack;
  spec.flags = 0x18;  // PSH|ACK: looks like application data
  spec.window = tcp->window;

  if (params.badseq) {
    spec.seq = apply_badseq(tcp->seq);
    append_layer(layers, "badseq");
  }
  if (params.datanoack) {
    spec.flags = static_cast<std::uint16_t>(spec.flags & ~0x0010u);
    append_layer(layers, "datanoack");
  }
  if (params.badack) {
    spec.ack = tcp->ack - 10'000u;
    append_layer(layers, "badack");
  }
  if (params.flags_set != 0 || params.flags_unset != 0) {
    const auto set = static_cast<unsigned>(params.flags_set);
    const auto unset = static_cast<unsigned>(params.flags_unset);
    spec.flags = static_cast<std::uint16_t>((static_cast<unsigned>(spec.flags) | set) & ~unset);
    append_layer(layers, "tcp-flags");
  }

  // TCP options: timestamp (PAWS) and/or MD5, in one contiguous buffer.
  std::vector<std::uint8_t> options;
  if (params.ts) {
    options.push_back(8);   // kind: timestamp
    options.push_back(10);  // length
    const std::uint32_t tsval =
        tcp->has_timestamps ? static_cast<std::uint32_t>(tcp->tsval - 600'000u) : 1u;
    const std::uint32_t tsecr = tcp->has_timestamps ? tcp->tsecr : 0u;
    options.push_back(static_cast<std::uint8_t>(tsval >> 24u));
    options.push_back(static_cast<std::uint8_t>((tsval >> 16u) & 0xFFu));
    options.push_back(static_cast<std::uint8_t>((tsval >> 8u) & 0xFFu));
    options.push_back(static_cast<std::uint8_t>(tsval & 0xFFu));
    options.push_back(static_cast<std::uint8_t>(tsecr >> 24u));
    options.push_back(static_cast<std::uint8_t>((tsecr >> 16u) & 0xFFu));
    options.push_back(static_cast<std::uint8_t>((tsecr >> 8u) & 0xFFu));
    options.push_back(static_cast<std::uint8_t>(tsecr & 0xFFu));
    append_layer(layers, "ts");
  }
  if (params.md5sig) {
    const auto md5_option = build_md5_option();
    options.insert(options.end(), md5_option.begin(), md5_option.end());
    append_layer(layers, "md5sig");
  }
  spec.tcp_options = options;

  std::vector<std::uint8_t> payload;
  if (params.real_ch) {
    if (real_ch.empty()) {
      return fail(Err::runtime, "fake: source=real-ch needs the captured ClientHello");
    }
    const auto built =
        l7::build_fake_client_hello(real_ch, params.sni, params.dupsid, params.padencap);
    if (!built) {
      return std::unexpected(built.error());
    }
    payload = *built;
    append_layer(layers, "real-ch");
    if (params.padencap > 0) {
      append_layer(layers, "padencap");
    }
  } else if (!params.pattern.empty()) {
    payload = params.pattern;
    if (payload.size() > k_max_fake_payload) {
      payload.resize(k_max_fake_payload);
    }
    append_layer(layers, "pattern");
  } else {
    const std::string fake_sni = sni.empty() ? std::string("www.example.com") : std::string(sni);
    payload = tls_client_hello(fake_sni);
  }
  if (payload.size() > k_max_fake_payload) {
    return fail(Err::runtime, "fake payload is " + str::from_u64(payload.size()) + " bytes (> " +
                                  str::from_u64(k_max_fake_payload) +
                                  "); a raw packet this large cannot be sent, fake skipped");
  }
  spec.payload = payload;

  auto packet = pkt::build_tcp(spec);
  if (!packet) {
    return std::unexpected(packet.error());
  }

  if (params.badsum) {
    const std::size_t ip_header = original.version == pkt::IpVersion::v4 ? 20u : 40u;
    corrupt_tcp_checksum(*packet, ip_header);
    append_layer(layers, "badsum");
  }

  const unsigned extension_count = params.hopbyhop2 ? 2u : (params.hopbyhop ? 1u : 0u);
  if (extension_count > 0 && original.version == pkt::IpVersion::v6 &&
      add_ipv6_extension_headers(*packet, extension_count)) {
    append_layer(layers, extension_count == 2 ? "hopbyhop2" : "hopbyhop");
  }

  ApprovedFake approved;
  approved.bytes = std::move(*packet);
  approved.seq = spec.seq;
  approved.payload_len = payload.size();
  approved.ttl = spec.ttl;
  approved.layers = std::move(layers);
  return approved;
}

}  // namespace kestrel::desync
