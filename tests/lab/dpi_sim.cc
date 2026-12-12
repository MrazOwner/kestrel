// Test-only DPI simulator: intercepts packets on an ingress NFQUEUE inside the
// lab netns and mimics provider-side filtering. Never installed with kestrel.
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <libmnl/libmnl.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "l7/l7_tls.h"
#include "l7/l7_tls_ch.h"
#include "quic/quic_crypto.h"

namespace {

struct Config {
  std::string mode = "none";  // none|stateless|reassembling|checksum|quic_sni|quic_block
  int queue = 10;
  std::vector<std::string> block;
  bool drop_badsum = false;
  bool require_ts = false;
  int drop_low_ttl = -1;  // drop packets whose TTL is <= this (path emulation)
  std::string log;
};

std::ofstream g_log;
std::uint64_t g_seen = 0;
std::uint64_t g_dropped = 0;
std::uint64_t g_fakes = 0;
std::uint64_t g_fragments = 0;

void log_event(std::string_view text) {
  if (g_log) {
    g_log << text << '\n';
    g_log.flush();
  }
}

bool sni_blocked(std::string_view sni, const std::vector<std::string>& block) {
  for (const std::string& entry : block) {
    if (sni == entry) {
      return true;
    }
    if (sni.size() > entry.size() && sni.ends_with(entry) &&
        sni[sni.size() - entry.size() - 1] == '.') {
      return true;
    }
  }
  return false;
}

bool payload_contains(std::span<const std::uint8_t> payload, std::string_view needle) {
  if (needle.empty() || payload.size() < needle.size()) {
    return false;
  }
  const auto* begin = payload.data();
  const auto* end = begin + payload.size();
  const auto* found = std::search(begin, end, needle.begin(), needle.end());
  return found != end;
}

std::uint32_t sum16(std::span<const std::uint8_t> data) {
  std::uint32_t sum = 0;
  for (std::size_t i = 0; i + 1 < data.size(); i += 2) {
    sum += static_cast<std::uint32_t>((static_cast<unsigned>(data[i]) << 8u) | data[i + 1]);
  }
  if (data.size() % 2 != 0) {
    sum += static_cast<std::uint32_t>(data[data.size() - 1] << 8u);
  }
  return sum;
}

std::uint32_t fold(std::uint32_t sum) {
  while ((sum >> 16u) != 0) {
    sum = (sum & 0xFFFFu) + (sum >> 16u);
  }
  return sum;
}

bool l4_checksum_ok(std::span<const std::uint8_t> ip, std::size_t ihl, std::size_t l4_len,
                    std::uint8_t proto) {
  const std::span<const std::uint8_t> l4 = ip.subspan(ihl, l4_len);
  if (proto == 17) {
    if (l4.size() < 8) {
      return false;
    }
    if (l4[6] == 0 && l4[7] == 0) {
      return true;  // UDP checksum disabled (IPv4).
    }
  }
  std::uint32_t sum = 0;
  for (std::size_t i = 12; i < 20; i += 2) {
    sum += static_cast<std::uint32_t>((static_cast<unsigned>(ip[i]) << 8u) | ip[i + 1]);
  }
  sum += proto;
  sum += static_cast<std::uint32_t>(l4_len);
  sum += sum16(l4);
  return fold(sum) == 0xFFFFu;
}

bool tcp_has_timestamps(std::span<const std::uint8_t> l4) {
  if (l4.size() < 20) {
    return false;
  }
  const std::size_t header_len = static_cast<std::size_t>(l4[12] >> 4u) * 4u;
  if (header_len <= 20 || header_len > l4.size()) {
    return false;
  }
  std::size_t offset = 20;
  while (offset < header_len) {
    const std::uint8_t kind = l4[offset];
    if (kind == 0) {
      return false;
    }
    if (kind == 1) {
      ++offset;
      continue;
    }
    if (offset + 1 >= header_len) {
      return false;
    }
    const std::size_t length = l4[offset + 1];
    if (length < 2 || offset + length > header_len) {
      return false;
    }
    if (kind == 8 && length == 10) {
      return true;
    }
    offset += length;
  }
  return false;
}

struct FlowState {
  std::uint32_t base_seq = 0;
  std::vector<std::uint8_t> stream;
  std::vector<bool> present;  // which stream bytes were really received
  bool decided = false;
  bool blocked = false;
};

struct SimState {
  Config cfg;
  std::map<std::string, FlowState> flows;
};

bool parse_blocked_tls(SimState& state, const std::uint8_t* ip, std::size_t /*len*/,
                       std::size_t ihl, std::size_t l4_len) {
  const std::span<const std::uint8_t> l4(ip + ihl, l4_len);
  if (l4.size() < 20) {
    return false;
  }
  const std::size_t header_len = static_cast<std::size_t>(l4[12] >> 4u) * 4u;
  if (header_len > l4.size()) {
    return false;
  }
  const std::uint16_t sport =
      static_cast<std::uint16_t>((static_cast<unsigned>(l4[0]) << 8u) | l4[1]);
  const std::uint16_t dport =
      static_cast<std::uint16_t>((static_cast<unsigned>(l4[2]) << 8u) | l4[3]);
  const std::uint32_t seq =
      (static_cast<std::uint32_t>(l4[4]) << 24u) | (static_cast<std::uint32_t>(l4[5]) << 16u) |
      (static_cast<std::uint32_t>(l4[6]) << 8u) | static_cast<std::uint32_t>(l4[7]);
  const std::span<const std::uint8_t> payload = l4.subspan(header_len);
  if (payload.empty()) {
    return false;
  }
  std::string key = std::to_string(sport) + "->" + std::to_string(dport) + ":" +
                    std::to_string(ip[12]) + "." + std::to_string(ip[13]) + "." +
                    std::to_string(ip[14]) + "." + std::to_string(ip[15]);

  if (state.cfg.mode == "string") {
    // A string-matching DPI looks for the blocked host anywhere in each packet
    // (the common cheap implementation), no reassembly and no TLS parsing.
    for (const std::string& host : state.cfg.block) {
      if (payload_contains(payload, host)) {
        log_event("drop string host=" + host + " flow=" + key);
        return true;
      }
    }
    return false;
  }

  if (state.cfg.mode == "stateless") {
    // A stateless DPI parses each packet independently (single TLS record);
    // it never buffers across segments.
    const auto hello = kestrel::l7::parse_client_hello(payload);
    if (hello.status == kestrel::l7::HelloStatus::ok && sni_blocked(hello.sni, state.cfg.block)) {
      log_event("drop stateless sni=" + hello.sni + " flow=" + key);
      return true;
    }
    return false;
  }

  if (state.cfg.mode == "reassembling") {
    FlowState& flow = state.flows[key];
    if (flow.stream.empty()) {
      flow.base_seq = seq;
    }
    auto relative = static_cast<std::int32_t>(seq - flow.base_seq);
    if (relative < 0) {
      // A segment that starts before the current base: shift the buffer right so
      // the earlier bytes become the front (the lab client may release held
      // packets out of order).
      const auto shift = static_cast<std::size_t>(-relative);
      if (flow.stream.size() + shift > 65536) {
        return false;
      }
      flow.stream.insert(flow.stream.begin(), shift, 0);
      flow.present.insert(flow.present.begin(), shift, false);
      flow.base_seq = seq;
      relative = 0;
    }
    if (relative >= 0 && static_cast<std::size_t>(relative) + payload.size() <= 65536) {
      if (flow.stream.size() < static_cast<std::size_t>(relative) + payload.size()) {
        flow.stream.resize(static_cast<std::size_t>(relative) + payload.size());
        flow.present.resize(flow.stream.size(), false);
      }
      for (std::size_t i = 0; i < payload.size(); ++i) {
        const auto index = static_cast<std::size_t>(relative) + i;
        if (!flow.present[index]) {
          flow.stream[index] = payload[i];
          flow.present[index] = true;
        }
      }
    }
    if (flow.decided) {
      return flow.blocked;
    }
    // Passive reassembly: packets flow through while the stream is buffered
    // (a real DPI must not drop them, otherwise it could not decide later);
    // only the packet that completes a blocked ClientHello is dropped and the
    // flow stays blocked.
    const auto& stream = flow.stream;
    if (stream.size() < 5 || stream[0] != 0x16) {
      return false;
    }
    const std::size_t record_len = (static_cast<std::size_t>(stream[3]) << 8u) | stream[4];
    if (5 + record_len > stream.size()) {
      return false;
    }
    for (std::size_t i = 0; i < 5 + record_len; ++i) {
      if (i >= flow.present.size() || !flow.present[i]) {
        return false;  // still waiting for missing bytes, never decide early
      }
    }
    const std::span<const std::uint8_t> handshake(stream.data() + 5, record_len);
    if (handshake.size() < 4 || handshake[0] != 1) {
      flow.decided = true;
      return false;
    }
    const std::size_t body_len = (static_cast<std::size_t>(handshake[1]) << 16u) |
                                 (static_cast<std::size_t>(handshake[2]) << 8u) | handshake[3];
    if (4 + body_len > handshake.size()) {
      // The first record does not hold the whole ClientHello (tlsrec): a DPI
      // that parses one record cannot see the SNI and gives up.
      flow.decided = true;
      log_event("pass record-split flow=" + key);
      return false;
    }
    const auto parsed = kestrel::l7::parse_client_hello_body(
        std::span<const std::uint8_t>(handshake.data() + 4, body_len));
    flow.decided = true;
    if (parsed.has_value() && sni_blocked(parsed->sni, state.cfg.block)) {
      flow.blocked = true;
      log_event("drop reassembled sni=" + parsed->sni + " flow=" + key);
    } else {
      log_event("pass reassembled sni=" + (parsed.has_value() ? parsed->sni : std::string()) +
                " flow=" + key);
    }
    return flow.blocked;
  }

  if (state.cfg.mode == "checksum") {
    if (state.cfg.require_ts && payload.size() > 0 && !tcp_has_timestamps(l4)) {
      log_event("drop no-timestamps flow=" + key);
      return true;
    }
    return false;
  }
  return false;
}

bool parse_blocked_quic(SimState& state, std::span<const std::uint8_t> datagram,
                        const std::uint8_t* ip, std::size_t len) {
  const std::uint16_t frag =
      static_cast<std::uint16_t>(((static_cast<unsigned>(ip[6]) & 0x1Fu) << 8u) | ip[7]);
  const bool fragmented = (frag & 0x3FFFu) != 0 || (static_cast<unsigned>(ip[6]) & 0x20u) != 0;
  if (fragmented) {
    ++g_fragments;
    log_event("udp fragment size=" + std::to_string(len));
    return false;  // stateless DPI cannot reassemble IP fragments
  }
  const auto hello = kestrel::quic::extract_client_hello(datagram);
  if (!hello.has_value()) {
    return false;
  }
  log_event("quic ch sni=" + hello->sni + " alpn=" + hello->alpn + " tp=" +
            (hello->transport_params ? "1" : "0") + " ks=" + (hello->key_share ? "1" : "0"));
  if (sni_blocked(hello->sni, state.cfg.block)) {
    log_event("drop quic sni=" + hello->sni);
    return true;
  }
  return false;
}

int callback(struct nfq_q_handle* qh, struct nfgenmsg* /*nfmsg*/, struct nfq_data* nfa,
             void* data) {
  auto* state = static_cast<SimState*>(data);
  const struct nfqnl_msg_packet_hdr* header = nfq_get_msg_packet_hdr(nfa);
  if (header == nullptr) {
    return -1;
  }
  const std::uint32_t id = ntohl(header->packet_id);
  unsigned char* raw = nullptr;
  const int length = nfq_get_payload(nfa, &raw);
  if (length < 20) {
    return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
  }
  const std::span<const std::uint8_t> ip(raw, static_cast<std::size_t>(length));
  if ((ip[0] >> 4u) != 4) {
    return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
  }
  ++g_seen;
  const std::size_t ihl = static_cast<std::size_t>(static_cast<unsigned>(ip[0]) & 0x0Fu) * 4u;
  const std::uint16_t total =
      static_cast<std::uint16_t>((static_cast<unsigned>(ip[2]) << 8u) | ip[3]);
  if (ihl < 20 || ihl > ip.size() || total > ip.size()) {
    return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
  }
  const std::uint8_t proto = ip[9];
  const std::size_t l4_len = total - ihl;
  const std::uint8_t ttl = ip[8];
  if (state->cfg.drop_low_ttl >= 0 && ttl <= state->cfg.drop_low_ttl) {
    // The DPI sits before the packet dies on the path: it still inspects the
    // payload (and may be confused by it), then the packet is dropped.
    if (proto == 6 && l4_len >= 20) {
      (void)parse_blocked_tls(*state, ip.data(), ip.size(), ihl, l4_len);
    }
    ++g_dropped;
    log_event("drop low-ttl ttl=" + std::to_string(ttl) + " proto=" + std::to_string(proto));
    return nfq_set_verdict(qh, id, NF_DROP, 0, nullptr);
  }

  if (state->cfg.mode == "quic_block") {
    if (proto == 17 && l4_len >= 8) {
      const auto dport =
          static_cast<std::uint16_t>((static_cast<unsigned>(ip[ihl + 2]) << 8u) | ip[ihl + 3]);
      if (dport == 443) {
        ++g_dropped;
        log_event("drop all udp/443");
        return nfq_set_verdict(qh, id, NF_DROP, 0, nullptr);
      }
    }
    return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
  }

  if (state->cfg.mode == "none") {
    return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
  }

  if (proto == 6 && l4_len >= 20) {
    if (!l4_checksum_ok(ip, ihl, l4_len, proto)) {
      ++g_fakes;
      log_event("fake badsum tcp");
      if (state->cfg.drop_badsum) {
        ++g_dropped;
        log_event("drop badsum tcp");
        return nfq_set_verdict(qh, id, NF_DROP, 0, nullptr);
      }
    }
    if (parse_blocked_tls(*state, ip.data(), ip.size(), ihl, l4_len)) {
      ++g_dropped;
      return nfq_set_verdict(qh, id, NF_DROP, 0, nullptr);
    }
    return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
  }

  if (proto == 17 && l4_len >= 8 && state->cfg.mode == "quic_sni") {
    const auto dport =
        static_cast<std::uint16_t>((static_cast<unsigned>(ip[ihl + 2]) << 8u) | ip[ihl + 3]);
    if (dport == 443) {
      const std::span<const std::uint8_t> datagram(ip.data() + ihl + 8, l4_len - 8);
      if (!datagram.empty() && parse_blocked_quic(*state, datagram, ip.data(), ip.size())) {
        ++g_dropped;
        return nfq_set_verdict(qh, id, NF_DROP, 0, nullptr);
      }
    }
  }
  return nfq_set_verdict(qh, id, NF_ACCEPT, 0, nullptr);
}

volatile std::sig_atomic_t g_stop = 0;
void on_signal(int) {
  g_stop = 1;
}

}  // namespace

int main(int argc, char** argv) {
  Config cfg;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg = argv[i];
    const auto next = [&]() -> std::string {
      return (i + 1 < argc) ? std::string(argv[++i]) : std::string();
    };
    if (arg == "--mode") {
      cfg.mode = next();
    } else if (arg == "--queue") {
      cfg.queue = std::stoi(next());
    } else if (arg == "--block") {
      std::string list = next();
      std::size_t start = 0;
      while (start <= list.size()) {
        const std::size_t comma = list.find(',', start);
        cfg.block.push_back(list.substr(start, comma - start));
        if (comma == std::string::npos) {
          break;
        }
        start = comma + 1;
      }
    } else if (arg == "--drop-badsum") {
      cfg.drop_badsum = true;
    } else if (arg == "--require-ts") {
      cfg.require_ts = true;
    } else if (arg == "--drop-low-ttl") {
      cfg.drop_low_ttl = std::stoi(next());
    } else if (arg == "--log") {
      cfg.log = next();
    }
  }
  if (!cfg.log.empty()) {
    g_log.open(cfg.log, std::ios::app);
  }
  std::signal(SIGTERM, on_signal);
  std::signal(SIGINT, on_signal);
  log_event("start mode=" + cfg.mode + " queue=" + std::to_string(cfg.queue));

  struct nfq_handle* handle = nfq_open();
  if (handle == nullptr) {
    std::fprintf(stderr, "dpi_sim: nfq_open failed: %s\n", std::strerror(errno));
    return 1;
  }
  nfq_unbind_pf(handle, AF_INET);
  if (nfq_bind_pf(handle, AF_INET) < 0) {
    std::fprintf(stderr, "dpi_sim: nfq_bind_pf failed\n");
    return 1;
  }
  static SimState state;
  state.cfg = cfg;
  struct nfq_q_handle* queue =
      nfq_create_queue(handle, static_cast<std::uint16_t>(cfg.queue), &callback, &state);
  if (queue == nullptr) {
    std::fprintf(stderr, "dpi_sim: cannot bind queue %d\n", cfg.queue);
    return 1;
  }
  nfq_set_mode(queue, NFQNL_COPY_PACKET, 0xFFFF);
  const int fd = nfq_fd(handle);
  // Bound the receive wait so SIGTERM is always observed promptly (a blocking
  // recv would keep `wait` in lab.sh stuck forever).
  timeval receive_timeout{};
  receive_timeout.tv_usec = 200000;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &receive_timeout, sizeof(receive_timeout));
  std::vector<char> buffer(65536);
  while (g_stop == 0) {
    const ssize_t received = recv(fd, buffer.data(), buffer.size(), 0);
    if (received < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      break;
    }
    nfq_handle_packet(handle, buffer.data(), static_cast<int>(received));
  }
  nfq_destroy_queue(queue);
  nfq_close(handle);
  log_event("stop seen=" + std::to_string(g_seen) + " dropped=" + std::to_string(g_dropped) +
            " fakes=" + std::to_string(g_fakes) + " fragments=" + std::to_string(g_fragments));
  return 0;
}
