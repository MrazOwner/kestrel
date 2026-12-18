#include "engine/engine_steps.h"
#include <array>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <vector>

#include <span>
#include <string_view>
#include <utility>
#include "desync/desync_dup.h"
#include "desync/desync_seqovl.h"
#include "desync/desync_ttl.h"
#include "desync/fake_guard.h"
#include "l7/l7_tls_rec.h"
#include "packets/pkt_build.h"
#include "packets/pkt_ipv4.h"
#include "packets/pkt_ipv6.h"
#include "packets/pkt_rewrite.h"
#include "packets/pkt_tcp.h"
#include "quic/quic.h"
#include "quic/quic_crypto.h"
#include "split/split.h"
#include "util/rand.h"
#include "util/str.h"

namespace kestrel::engine {

namespace {

Result<std::vector<std::uint8_t>> build_segment(const pkt::PktView& view, const pkt::TcpInfo& tcp,
                                                std::uint32_t seq,
                                                std::span<const std::uint8_t> payload,
                                                std::uint16_t flags, std::uint16_t urgent = 0,
                                                std::span<const std::uint8_t> options = {}) {
  pkt::BuildSpec spec;
  spec.version = view.version;
  if (view.version == pkt::IpVersion::v4) {
    const auto src = pkt::ipv4_src(view.bytes);
    const auto dst = pkt::ipv4_dst(view.bytes);
    std::copy(src.begin(), src.end(), spec.src.begin());
    std::copy(dst.begin(), dst.end(), spec.dst.begin());
  } else {
    const auto src = pkt::ipv6_src(view.bytes);
    const auto dst = pkt::ipv6_dst(view.bytes);
    std::copy(src.begin(), src.end(), spec.src.begin());
    std::copy(dst.begin(), dst.end(), spec.dst.begin());
  }
  spec.ttl = view.ttl;
  spec.ip_id = view.ip_id;
  spec.sport = tcp.src_port;
  spec.dport = tcp.dst_port;
  spec.seq = seq;
  spec.ack = tcp.ack;
  spec.flags = flags;
  spec.window = tcp.window;
  spec.urgent = urgent;
  spec.tcp_options = options;
  spec.payload = payload;
  return pkt::build_tcp(spec);
}

Result<std::vector<std::uint8_t>> build_udp_packet(const pkt::PktView& view,
                                                   std::span<const std::uint8_t> payload,
                                                   std::uint8_t ttl, bool break_checksum) {
  pkt::BuildSpec spec;
  spec.version = view.version;
  if (view.version == pkt::IpVersion::v4) {
    const auto src = pkt::ipv4_src(view.bytes);
    const auto dst = pkt::ipv4_dst(view.bytes);
    std::copy(src.begin(), src.end(), spec.src.begin());
    std::copy(dst.begin(), dst.end(), spec.dst.begin());
  } else {
    const auto src = pkt::ipv6_src(view.bytes);
    const auto dst = pkt::ipv6_dst(view.bytes);
    std::copy(src.begin(), src.end(), spec.src.begin());
    std::copy(dst.begin(), dst.end(), spec.dst.begin());
  }
  spec.ttl = ttl;
  spec.ip_id = rand::u16();
  const unsigned sport_high = view.bytes[view.l4_offset];
  const unsigned dport_high = view.bytes[view.l4_offset + 2];
  spec.sport = static_cast<std::uint16_t>((sport_high << 8u) | view.bytes[view.l4_offset + 1]);
  spec.dport = static_cast<std::uint16_t>((dport_high << 8u) | view.bytes[view.l4_offset + 3]);
  spec.payload = payload;
  auto packet = pkt::build_udp(spec);
  if (!packet) {
    return std::unexpected(packet.error());
  }
  if (break_checksum) {
    const std::size_t udp_checksum = view.l4_offset + 6;
    if (packet->size() > udp_checksum + 1) {
      (*packet)[udp_checksum] = static_cast<std::uint8_t>((*packet)[udp_checksum] ^ 0xFFu);
      (*packet)[udp_checksum + 1] = static_cast<std::uint8_t>((*packet)[udp_checksum + 1] ^ 0xFFu);
    }
  }
  return packet;
}

bool from_split_plan(const split::Plan& source, PendingPlan& plan) {
  plan.emissions.clear();
  plan.emissions.reserve(source.emissions.size());
  for (const split::Emission& emission : source.emissions) {
    plan.emissions.push_back(Emission{emission.bytes});
  }
  return true;
}

}  // namespace

bool build_plan(const std::vector<cfg::Step>& steps, const pkt::PktView& first_packet,
                std::optional<std::size_t> sni_offset, std::uint8_t default_ttl, PendingPlan& plan,
                std::string_view host) {
  if (!first_packet.has_l4()) {
    plan.reason = "first packet has no L4 header";
    return false;
  }

  for (const cfg::Step& step : steps) {
    if (step.kind == cfg::StepKind::fake) {
      continue;  // fake emission is added by the pipeline before this plan
    }

    split::Plan built;
    switch (step.kind) {
      case cfg::StepKind::split:
      case cfg::StepKind::disorder:
      case cfg::StepKind::ipfrag: {
        if (first_packet.payload_len == 0) {
          plan.reason = "step requires a payload";
          return false;
        }
        split::Technique technique = split::Technique::tcp_split;
        split::Order order = split::Order::forward;
        if (step.kind == cfg::StepKind::disorder) {
          technique = split::Technique::tcp_disorder;
          order = split::Order::disorder;
        } else if (step.kind == cfg::StepKind::ipfrag) {
          technique = split::Technique::ip_fragments;
        }
        const auto offset = split::resolve_position(step.at, sni_offset, first_packet.payload_len,
                                                    host.size(), host);
        if (!offset.has_value()) {
          plan.reason = "split position '" + step.at + "' does not resolve";
          return false;
        }
        const auto split_plan = split::plan(first_packet, technique, *offset, order);
        if (!split_plan) {
          plan.reason = split_plan.error().message;
          return false;
        }
        built = *split_plan;
        plan.reason = std::string(split::to_string(technique)) + "@" + str::from_u64(*offset) +
                      " parts=" + str::from_u64(built.emissions.size());
        break;
      }
      case cfg::StepKind::ttl: {
        const std::uint8_t ttl =
            step.fake_ttl == 0 ? default_ttl : desync::resolve_fake_ttl(step.fake_ttl, default_ttl);
        const auto rewrite = desync::plan_ttl_rewrite(first_packet, ttl);
        if (!rewrite) {
          plan.reason = rewrite.error().message;
          return false;
        }
        built = *rewrite;
        plan.reason = "ttl=" + str::from_u64(ttl);
        break;
      }
      case cfg::StepKind::dup: {
        if (first_packet.payload_len == 0) {
          plan.reason = "dup requires a payload";
          return false;
        }
        const unsigned count = step.repeats == 0 ? 2u : step.repeats;
        const auto dup = desync::plan_dup(first_packet, count);
        if (!dup) {
          plan.reason = dup.error().message;
          return false;
        }
        built = *dup;
        plan.reason = "dup=" + str::from_u64(count) + " (count-1 copies with ttl=1)";
        break;
      }
      case cfg::StepKind::seqovl: {
        if (first_packet.payload_len == 0) {
          plan.reason = "seqovl requires a payload";
          return false;
        }
        std::vector<std::uint8_t> pattern;
        if (!step.pattern.empty()) {
          const auto parsed = str::parse_hex(step.pattern);
          if (!parsed.has_value()) {
            plan.reason = "seqovl: invalid pattern hex";
            return false;
          }
          pattern = *parsed;
        }
        const auto seqovl = desync::plan_seqovl(first_packet, step.overlap, pattern);
        if (!seqovl) {
          plan.reason = seqovl.error().message;
          return false;
        }
        built = *seqovl;
        plan.reason = "seqovl=" + str::from_u64(step.overlap) +
                      " parts=" + str::from_u64(built.emissions.size());
        break;
      }
      case cfg::StepKind::tlsrec: {
        // On-path tlsrec cannot work: splitting one record into two adds a
        // 5-byte TLS header, so the server's rcv_nxt shifts while the client
        // keeps its own seq and the next client segment loses its first bytes.
        // It only works in a SOCKS-style proxy that rewrites the whole stream.
        plan.reason =
            "tlsrec is not usable on-path (adds a TLS header, breaks TCP seq); "
            "use split/seqovl instead";
        return false;
      }
      case cfg::StepKind::multisplit: {
        plan.reason = "multisplit needs the whole ClientHello (stream plan)";
        return false;
      }
      case cfg::StepKind::udp_fake: {
        if (first_packet.l4 != pkt::L4Proto::udp) {
          plan.reason = "udp-fake requires a UDP packet";
          return false;
        }
        std::vector<std::uint8_t> blob = step.blob_data;
        if (blob.empty() && !step.pattern.empty()) {
          const auto parsed = str::parse_hex(step.pattern);
          if (!parsed.has_value()) {
            plan.reason = "udp-fake: invalid pattern hex";
            return false;
          }
          blob = *parsed;
        }
        if (blob.empty()) {
          plan.reason = "udp-fake: empty blob";
          return false;
        }
        if (step.udp_len != 0 && blob.size() < step.udp_len) {
          const std::size_t old_size = blob.size();
          blob.resize(step.udp_len);
          rand::fill(std::span<std::uint8_t>(blob.data() + old_size, blob.size() - old_size));
        }
        const unsigned count = step.repeats == 0 ? 1u : step.repeats;
        const std::uint8_t ttl =
            step.fake_ttl == 0 ? default_ttl : desync::resolve_fake_ttl(step.fake_ttl, default_ttl);
        plan.emissions.clear();
        for (unsigned copy = 0; copy < count; ++copy) {
          std::vector<std::uint8_t> payload = blob;
          for (const auto& [offset, length] : step.mutate_ranges) {
            if (offset >= payload.size()) {
              continue;
            }
            const std::size_t span = std::min<std::size_t>(length, payload.size() - offset);
            rand::fill(std::span<std::uint8_t>(payload.data() + offset, span));
          }
          const auto fake = build_udp_packet(first_packet, payload, ttl, /*break_checksum=*/false);
          if (!fake) {
            plan.reason = "udp-fake: cannot build the decoy datagram";
            return false;
          }
          plan.emissions.push_back(Emission{*fake});
        }
        // Re-emit the original datagram: fakes are decoys only.
        plan.emissions.push_back(Emission{
            std::vector<std::uint8_t>(first_packet.bytes.begin(), first_packet.bytes.end())});
        plan.fakes = count;
        plan.reason = "udp-fake repeats=" + str::from_u64(count);
        return true;
      }
      case cfg::StepKind::quic_desync: {
        if (first_packet.l4 != pkt::L4Proto::udp) {
          plan.reason = "quic-desync: packet is not UDP";
          return false;
        }
        std::vector<std::uint8_t> pattern;
        if (!step.pattern.empty()) {
          const auto parsed = str::parse_hex(step.pattern);
          if (!parsed.has_value()) {
            plan.reason = "quic-desync: invalid pattern hex";
            return false;
          }
          pattern = *parsed;
        }
        const unsigned count = step.repeats == 0 ? 2u : step.repeats;
        const std::uint8_t ttl =
            step.fake_ttl == 0 ? default_ttl : desync::resolve_fake_ttl(step.fake_ttl, default_ttl);
        // Crypto-valid decoy: a real ClientHello with a chosen (or the captured)
        // SNI, encrypted under keys derived from the decoy's own DCID. DPI can
        // decrypt and parse it, the server drops it because of TTL/checksum.
        std::string fake_sni = step.sni;
        if (fake_sni.empty()) {
          if (const auto real_sni = quic::extract_client_sni(first_packet.payload());
              real_sni.has_value()) {
            fake_sni = *real_sni;
          }
        }
        plan.emissions.clear();
        for (unsigned copy = 0; copy < count; ++copy) {
          std::optional<std::vector<std::uint8_t>> fake;
          if (!fake_sni.empty()) {
            const std::string_view alpn = step.alpn.empty() ? std::string_view("h3") : step.alpn;
            const std::size_t fake_len = step.udp_len == 0 ? 1200 : step.udp_len;
            auto fake_built = quic::build_fake_initial(fake_sni, fake_len, alpn);
            if (fake_built.has_value()) {
              fake = std::move(*fake_built);
            }
          }
          if (!fake.has_value()) {
            auto fallback = quic::make_fake_initial(first_packet.payload(), pattern);
            if (!fallback.has_value()) {
              plan.reason = fallback.error().message;
              return false;
            }
            fake = std::move(*fallback);
          }
          const auto packet = build_udp_packet(first_packet, *fake, ttl, /*break_checksum=*/true);
          if (!packet) {
            plan.reason = "quic-desync: cannot build the fake datagram";
            return false;
          }
          plan.emissions.push_back(Emission{*packet});
        }
        std::string reason = "quic-desync fakes=" + str::from_u64(count);
        if (!fake_sni.empty()) {
          reason += ",sni=" + fake_sni;
        }
        if (!step.at.empty()) {
          const auto offset =
              split::resolve_position(step.at, std::nullopt, first_packet.payload_len);
          if (!offset.has_value()) {
            plan.reason = "quic-desync position '" + step.at + "' does not resolve";
            return false;
          }
          const auto frag = split::plan_ip_fragments(first_packet, *offset, split::Order::forward);
          if (!frag) {
            plan.reason = frag.error().message;
            return false;
          }
          for (const split::Emission& emission : frag->emissions) {
            plan.emissions.push_back(Emission{emission.bytes});
          }
          reason += ",ipfrag@" + str::from_u64(*offset);
        }
        plan.reason = std::move(reason);
        return true;
      }
      case cfg::StepKind::wssize: {
        std::vector<std::uint8_t> bytes(first_packet.bytes.begin(), first_packet.bytes.end());
        const auto rewritten = pkt::set_tcp_window(bytes, step.window);
        if (!rewritten) {
          plan.reason = rewritten.error().message;
          return false;
        }
        plan.emissions = {Emission{std::move(bytes)}};
        plan.reason = "wssize=" + str::from_u64(step.window);
        return true;
      }
      case cfg::StepKind::mss: {
        std::vector<std::uint8_t> bytes(first_packet.bytes.begin(), first_packet.bytes.end());
        const auto rewritten = pkt::set_tcp_mss(bytes, step.mss);
        if (!rewritten) {
          plan.reason = rewritten.error().message;
          return false;
        }
        plan.emissions = {Emission{std::move(bytes)}};
        plan.reason = "mss=" + str::from_u64(step.mss);
        return true;
      }
      case cfg::StepKind::tamper: {
        if (first_packet.payload_len == 0) {
          plan.reason = "tamper requires a payload";
          return false;
        }
        const auto offset = split::resolve_position(step.at, sni_offset, first_packet.payload_len,
                                                    host.size(), host);
        if (!offset.has_value()) {
          plan.reason = "tamper position '" + step.at + "' does not resolve";
          return false;
        }
        std::vector<std::uint8_t> bytes(first_packet.bytes.begin(), first_packet.bytes.end());
        const std::size_t index = first_packet.payload_offset + *offset;
        if (index >= bytes.size()) {
          plan.reason = "tamper: offset is outside the packet";
          return false;
        }
        bytes[index] = static_cast<std::uint8_t>(bytes[index] ^ 0xFFu);
        plan.emissions = {Emission{std::move(bytes)}};
        plan.reason = "tamper@" + str::from_u64(*offset);
        return true;
      }
      case cfg::StepKind::oob: {
        if (first_packet.payload_len == 0) {
          plan.reason = "oob requires a payload";
          return false;
        }
        const auto tcp =
            pkt::tcp_parse(first_packet.l4_bytes(), first_packet.l3_len - first_packet.l4_offset);
        if (!tcp) {
          plan.reason = tcp.error().message;
          return false;
        }
        std::uint8_t urgent_byte = 0;
        if (!step.pattern.empty()) {
          const auto pattern = str::parse_hex(step.pattern);
          if (!pattern.has_value() || pattern->empty()) {
            plan.reason = "oob: invalid pattern hex";
            return false;
          }
          urgent_byte = pattern->front();
        }
        const std::array<std::uint8_t, 1> urgent_data = {urgent_byte};
        const auto oob_packet =
            build_segment(first_packet, *tcp, tcp->seq - 1u, urgent_data, 0x0030u, 1);
        const auto real_packet =
            build_segment(first_packet, *tcp, tcp->seq, first_packet.payload(), 0x0018u);
        if (!oob_packet || !real_packet) {
          plan.reason = "oob: cannot build a segment";
          return false;
        }
        plan.emissions = {Emission{*oob_packet}, Emission{*real_packet}};
        plan.reason = "oob=1";
        return true;
      }
      default:
        continue;  // drop/accept are terminal flow decisions, not structural
    }

    return from_split_plan(built, plan);
  }

  plan.reason = "strategy has no structural step";
  return false;
}

bool build_stream_plan(const std::vector<cfg::Step>& steps, const pkt::PktView& first_packet,
                       std::span<const std::uint8_t> stream, std::optional<std::size_t> sni_offset,
                       std::size_t sni_len, std::uint8_t default_ttl, PendingPlan& plan,
                       std::string_view host) {
  std::vector<std::size_t> cuts;
  std::optional<std::size_t> disorder_from;
  bool disorder = false;
  std::vector<const cfg::Step*> fake_steps;
  const cfg::Step* seqovl_step = nullptr;
  const cfg::Step* tlsrec_step = nullptr;

  for (const cfg::Step& step : steps) {
    switch (step.kind) {
      case cfg::StepKind::split: {
        const auto offset =
            split::resolve_position(step.at, sni_offset, stream.size(), sni_len, host);
        if (!offset.has_value()) {
          plan.reason = "split position '" + step.at + "' does not resolve";
          return false;
        }
        cuts.push_back(*offset);
        break;
      }
      case cfg::StepKind::disorder: {
        disorder = true;
        if (!step.at.empty()) {
          const auto offset =
              split::resolve_position(step.at, sni_offset, stream.size(), sni_len, host);
          if (!offset.has_value()) {
            plan.reason = "disorder position '" + step.at + "' does not resolve";
            return false;
          }
          disorder_from = *offset;
        }
        break;
      }
      case cfg::StepKind::fake:
        fake_steps.push_back(&step);
        break;
      case cfg::StepKind::seqovl:
        seqovl_step = &step;
        break;
      case cfg::StepKind::multisplit: {
        const auto first =
            split::resolve_position(step.at, sni_offset, stream.size(), sni_len, host);
        if (!first.has_value()) {
          plan.reason = "multisplit position '" + step.at + "' does not resolve";
          return false;
        }
        cuts.push_back(*first);
        const std::size_t segments = step.repeats < 2 ? 2 : step.repeats;
        for (std::size_t index = 2; index < segments; ++index) {
          const std::size_t tail = stream.size() - *first;
          const std::size_t extra = *first + (tail * (index - 1)) / (segments - 1);
          if (extra > cuts.back() && extra < stream.size()) {
            cuts.push_back(extra);
          }
        }
        break;
      }
      case cfg::StepKind::tlsrec: {
        if (tlsrec_step != nullptr) {
          plan.reason = "only one tlsrec step is supported";
          return false;
        }
        tlsrec_step = &step;
        break;
      }
      default:
        plan.reason = "step is not supported in the stream plan";
        return false;
    }
  }

  std::vector<std::uint8_t> wire_stream(stream.begin(), stream.end());
  std::uint32_t seq_delta = 0;
  std::size_t tlsrec_cut = 0;
  if (tlsrec_step != nullptr) {
    if (seqovl_step != nullptr) {
      plan.reason = "tlsrec cannot be combined with seqovl";
      return false;
    }
    for (const cfg::Step& step : steps) {
      if (step.kind != cfg::StepKind::tlsrec && step.kind != cfg::StepKind::fake) {
        plan.reason = "tlsrec currently supports only fake before it";
        return false;
      }
    }
    const auto position =
        split::resolve_position(tlsrec_step->at, sni_offset, stream.size(), sni_len, host);
    if (!position.has_value()) {
      plan.reason = "tlsrec position '" + tlsrec_step->at + "' does not resolve";
      return false;
    }
    const auto record_split = l7::split_tls_record(stream, *position);
    if (!record_split.has_value()) {
      plan.reason = record_split.error().message;
      return false;
    }
    wire_stream = record_split->first;
    wire_stream.insert(wire_stream.end(), record_split->second.begin(), record_split->second.end());
    seq_delta = 5;
    tlsrec_cut = *position;
    cuts.push_back(tlsrec_cut);
  }
  std::sort(cuts.begin(), cuts.end());
  cuts.erase(std::unique(cuts.begin(), cuts.end()), cuts.end());

  if (cuts.empty()) {
    plan.reason = "multi-split needs at least one cut";
    return false;
  }
  const split::Order order = disorder ? split::Order::disorder : split::Order::forward;
  const auto stream_plan =
      split::plan_tcp_stream(first_packet, wire_stream, cuts, order, disorder_from);
  if (!stream_plan) {
    plan.reason = stream_plan.error().message;
    return false;
  }
  plan.emissions.clear();
  plan.emissions.reserve(stream_plan->emissions.size() + 3);
  if (seqovl_step != nullptr) {
    // Decoy overlapping the first bytes of the ClientHello: DPI sees conflicting
    // bytes at the real sequence numbers, while the server rejects the decoy
    // (low TTL and broken checksum), so the real stream stays intact.
    const auto tcp =
        pkt::tcp_parse(first_packet.l4_bytes(), first_packet.l3_len - first_packet.l4_offset);
    if (!tcp) {
      plan.reason = tcp.error().message;
      return false;
    }
    std::vector<std::uint8_t> pattern;
    if (!seqovl_step->pattern.empty()) {
      const auto parsed = str::parse_hex(seqovl_step->pattern);
      if (!parsed.has_value()) {
        plan.reason = "seqovl: invalid pattern hex";
        return false;
      }
      pattern = *parsed;
    }
    const std::size_t overlap = seqovl_step->overlap;
    std::vector<std::uint8_t> decoy(overlap * 2u, 0);
    for (std::size_t i = 0; i < decoy.size(); ++i) {
      if (!pattern.empty()) {
        decoy[i] = pattern[i % pattern.size()];
      }
    }
    pkt::BuildSpec spec;
    spec.version = first_packet.version;
    if (first_packet.version == pkt::IpVersion::v4) {
      const auto src = pkt::ipv4_src(first_packet.bytes);
      const auto dst = pkt::ipv4_dst(first_packet.bytes);
      std::copy(src.begin(), src.end(), spec.src.begin());
      std::copy(dst.begin(), dst.end(), spec.dst.begin());
    } else {
      const auto src = pkt::ipv6_src(first_packet.bytes);
      const auto dst = pkt::ipv6_dst(first_packet.bytes);
      std::copy(src.begin(), src.end(), spec.src.begin());
      std::copy(dst.begin(), dst.end(), spec.dst.begin());
    }
    spec.ttl = default_ttl == 0 ? 8 : default_ttl;
    spec.ip_id = rand::u16();
    spec.sport = tcp->src_port;
    spec.dport = tcp->dst_port;
    spec.seq = tcp->seq - static_cast<std::uint32_t>(overlap);
    spec.ack = tcp->ack;
    spec.flags = static_cast<std::uint16_t>((tcp->flags & ~0x0007u) | 0x0018u);
    spec.window = tcp->window;
    spec.payload = decoy;
    auto decoy_packet = pkt::build_tcp(spec);
    if (!decoy_packet) {
      plan.reason = "seqovl: cannot build the decoy";
      return false;
    }
    plan.emissions.push_back(Emission{*decoy_packet});
  }
  for (const cfg::Step* fake_step : fake_steps) {
    desync::FakeParams params;
    params.ttl = fake_step->fake_ttl;
    for (const cfg::Fooling fooling : fake_step->fool) {
      params.badsum = params.badsum || fooling == cfg::Fooling::badsum;
      params.badseq = params.badseq || fooling == cfg::Fooling::badseq;
      params.md5sig = params.md5sig || fooling == cfg::Fooling::md5sig;
      params.ipid = params.ipid || fooling == cfg::Fooling::ipid;
      params.hopbyhop = params.hopbyhop || fooling == cfg::Fooling::hopbyhop;
      params.hopbyhop2 = params.hopbyhop2 || fooling == cfg::Fooling::hopbyhop2;
      params.ts = params.ts || fooling == cfg::Fooling::ts;
      params.datanoack = params.datanoack || fooling == cfg::Fooling::datanoack;
      params.badack = params.badack || fooling == cfg::Fooling::badack;
    }
    params.real_ch = fake_step->source == "real-ch";
    params.sni = fake_step->sni;
    params.dupsid = fake_step->dupsid;
    if (!fake_step->pattern.empty()) {
      const auto parsed = str::parse_hex(fake_step->pattern);
      if (!parsed.has_value()) {
        plan.reason = "fake: invalid pattern hex";
        return false;
      }
      params.pattern = *parsed;
    }
    const auto fake = desync::make_fake(first_packet, params, "", default_ttl, stream);
    if (fake.has_value()) {
      const std::size_t copies =
          fake_step->repeats == 0 ? 1 : static_cast<std::size_t>(fake_step->repeats);
      for (std::size_t copy = 0; copy < copies; ++copy) {
        plan.emissions.push_back(Emission{fake->bytes});
      }
      plan.fakes += copies;
    }
  }
  for (const split::Emission& emission : stream_plan->emissions) {
    plan.emissions.push_back(Emission{emission.bytes});
  }
  std::string reason = "multi-split cuts=" + str::from_u64(cuts.size());
  if (disorder) {
    reason += ",disorder";
  }
  if (seqovl_step != nullptr) {
    reason += ",seqovl=" + str::from_u64(seqovl_step->overlap);
  }
  if (tlsrec_step != nullptr) {
    reason += ",tlsrec@" + str::from_u64(tlsrec_cut);
  }
  plan.seq_delta = seq_delta;
  plan.reason = reason + " parts=" + str::from_u64(stream_plan->emissions.size());
  return true;
}

UdpMorphResolution resolve_udp_morph(const std::vector<cfg::Step>& steps, const cfg::Config& config,
                                     std::uint32_t& cursor, bool rearm, std::uint8_t pulse_repeats,
                                     std::uint8_t auto_ttl) {
  UdpMorphResolution result;
  result.steps.reserve(steps.size());

  const auto pick = [](std::uint32_t low, std::uint32_t high) -> std::uint32_t {
    if (high <= low) {
      return low;
    }
    return low + rand::u32() % (high - low + 1);
  };

  for (const cfg::Step& step : steps) {
    if (step.kind != cfg::StepKind::udp_morph) {
      result.steps.push_back(step);
      continue;
    }
    const cfg::BlobPool* pool = nullptr;
    for (const cfg::BlobPool& candidate : config.blob_pools) {
      if (candidate.name == step.pool) {
        pool = &candidate;
        break;
      }
    }
    if (pool == nullptr || pool->blobs.empty()) {
      result.steps.push_back(step);
      continue;
    }
    const std::size_t count = pool->blobs.size();
    std::size_t index = 0;
    const bool forced_rotate = step.on_guard_rotate && rearm;
    if (forced_rotate || step.morph_mode == cfg::UdpMorphMode::sequence) {
      index = static_cast<std::size_t>(cursor % count);
    } else if (step.morph_mode == cfg::UdpMorphMode::weighted && !pool->weights.empty()) {
      std::uint64_t total = 0;
      for (const std::uint32_t weight : pool->weights) {
        total += weight;
      }
      std::uint64_t target = rand::u32() % (total == 0 ? 1 : total);
      for (std::size_t i = 0; i < count; ++i) {
        const std::uint64_t weight = i < pool->weights.size() ? pool->weights[i] : 0;
        if (target < weight) {
          index = i;
          break;
        }
        target -= weight;
      }
    } else {
      index = static_cast<std::size_t>(rand::u32() % count);
    }
    cursor = static_cast<std::uint32_t>((index + 1) % count);

    const auto choose_range = [&](std::uint32_t step_low, std::uint32_t step_high,
                                  std::uint32_t pool_low, std::uint32_t pool_high) {
      if (step_low != 0 || step_high != 0) {
        return pick(step_low, step_high);
      }
      return pick(pool_low, pool_high);
    };
    const std::uint32_t repeats = pulse_repeats != 0
                                      ? pulse_repeats
                                      : choose_range(step.repeats_min, step.repeats_max,
                                                     pool->repeats_min, pool->repeats_max);
    const std::uint32_t udp_len =
        choose_range(step.udp_len_min, step.udp_len_max, pool->udp_len_min, pool->udp_len_max);
    const std::uint32_t ttl =
        auto_ttl != 0 ? auto_ttl
                      : choose_range(step.ttl_min, step.ttl_max, pool->ttl_min, pool->ttl_max);

    cfg::Step fake = step;
    fake.kind = cfg::StepKind::udp_fake;
    fake.pool.clear();
    fake.blob.clear();
    fake.pattern.clear();
    fake.blob_data = pool->blobs[index];
    fake.repeats = static_cast<std::uint8_t>(repeats);
    fake.udp_len = static_cast<std::uint16_t>(udp_len);
    fake.fake_ttl = static_cast<std::uint8_t>(ttl);
    fake.repeats_min = 0;
    fake.repeats_max = 0;
    fake.udp_len_min = 0;
    fake.udp_len_max = 0;
    fake.ttl_min = 0;
    fake.ttl_max = 0;
    fake.morph_mode = cfg::UdpMorphMode::random;
    fake.on_guard_rotate = false;
    fake.mutate_ranges = step.mutate_ranges.empty() ? pool->mutate : step.mutate_ranges;
    result.steps.push_back(std::move(fake));

    if (!result.description.empty()) {
      result.description += ";";
    }
    result.description +=
        "udp-morph pool=" + pool->name + " blob=" + str::from_u64(index) +
        " repeats=" + str::from_u64(repeats) + " len=" + str::from_u64(udp_len) +
        " ttl=" + (auto_ttl != 0 ? "auto(" + str::from_u64(auto_ttl) + ")" : str::from_u64(ttl));
  }
  return result;
}

Result<std::vector<std::uint8_t>> build_udp_probe_packet(const pkt::PktView& view,
                                                         std::span<const std::uint8_t> payload,
                                                         std::uint8_t ttl) {
  return build_udp_packet(view, payload, ttl, /*break_checksum=*/false);
}

}  // namespace kestrel::engine
