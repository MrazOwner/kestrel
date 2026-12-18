#include "engine/engine_auto_ttl.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <arpa/inet.h>

#include "packets/pkt_ipv4.h"
#include "packets/pkt_ipv6.h"
#include "util/bytes.h"
#include "util/rand.h"
#include "util/str.h"

namespace kestrel::engine {

namespace {

constexpr std::uint64_t k_cache_ms = 5 * 60 * 1000;
constexpr std::uint64_t k_retry_ms = 30 * 1000;
constexpr std::uint64_t k_pending_ms = 3 * 1000;
constexpr std::uint16_t k_probe_udp_base = 256;
constexpr std::uint16_t k_probe_udp_step = 4;
constexpr std::uint8_t k_min_provider_hop = 3;
constexpr std::uint8_t k_min_probe_ttl = 2;
constexpr std::uint8_t k_max_probe_ttl = 12;

struct Quote {
  pkt::IpVersion version{pkt::IpVersion::v4};
  std::array<std::uint8_t, 16> dst{};
  std::uint16_t dport{0};
  std::uint16_t udp_len{0};
};

std::string ip_text(pkt::IpVersion version, const std::array<std::uint8_t, 16>& address) {
  char buffer[INET6_ADDRSTRLEN] = {};
  if (version == pkt::IpVersion::v4) {
    if (inet_ntop(AF_INET, address.data(), buffer, sizeof(buffer)) != nullptr) {
      return buffer;
    }
    return "?";
  }
  if (inet_ntop(AF_INET6, address.data(), buffer, sizeof(buffer)) != nullptr) {
    return buffer;
  }
  return "?";
}

bool parse_quote(const pkt::PktView& view, Quote& quote, std::array<std::uint8_t, 16>& router) {
  if (view.bytes.size() < 20) {
    return false;
  }
  const std::uint8_t version = static_cast<std::uint8_t>(view.bytes[0] >> 4u);
  if (version == 4) {
    const std::size_t ihl = static_cast<std::size_t>(view.bytes[0] & 0x0Fu) * 4u;
    if (ihl < 20 || view.bytes.size() < ihl + 8 || view.bytes[9] != 1) {
      return false;
    }
    const std::span<const std::uint8_t> icmp = view.bytes.subspan(ihl, view.bytes.size() - ihl);
    if (icmp.size() < 8 || icmp[0] != 11 || icmp[1] != 0) {
      return false;
    }
    std::copy_n(view.bytes.begin() + 12, 4, router.begin());
    const std::size_t quoted_offset = ihl + 8;
    if (quoted_offset + 20 > view.bytes.size()) {
      return false;
    }
    const std::span<const std::uint8_t> inner =
        view.bytes.subspan(quoted_offset, view.bytes.size() - quoted_offset);
    if ((inner[0] >> 4u) != 4) {
      return false;
    }
    const std::size_t inner_ihl = static_cast<std::size_t>(inner[0] & 0x0Fu) * 4u;
    if (inner_ihl < 20 || inner[9] != 17 || inner.size() < inner_ihl + 8) {
      return false;
    }
    std::copy_n(inner.begin() + 16, 4, quote.dst.begin());
    const std::span<const std::uint8_t> udp = inner.subspan(inner_ihl, 8);
    quote.version = pkt::IpVersion::v4;
    quote.dport = bytes::load_be16(udp.data() + 2);
    quote.udp_len = bytes::load_be16(udp.data() + 4);
    return true;
  }
  if (version == 6) {
    if (view.bytes.size() < 48 || view.bytes[6] != 58) {
      return false;
    }
    const std::span<const std::uint8_t> icmp = view.bytes.subspan(40);
    if (icmp.size() < 8 || icmp[0] != 3 || icmp[1] != 0) {
      return false;
    }
    std::copy_n(view.bytes.begin() + 8, 16, router.begin());
    const std::span<const std::uint8_t> inner = view.bytes.subspan(48);
    if (inner.size() < 40 + 8 || (inner[0] >> 4u) != 6 || inner[6] != 17) {
      return false;
    }
    std::copy_n(inner.begin() + 24, 16, quote.dst.begin());
    const std::span<const std::uint8_t> udp = inner.subspan(40, 8);
    quote.version = pkt::IpVersion::v6;
    quote.dport = bytes::load_be16(udp.data() + 2);
    quote.udp_len = bytes::load_be16(udp.data() + 4);
    return true;
  }
  return false;
}

std::vector<std::uint8_t> make_stun_probe(std::uint16_t udp_len) {
  const std::size_t payload_len = udp_len >= 8 ? static_cast<std::size_t>(udp_len - 8) : 20;
  std::vector<std::uint8_t> payload(payload_len, 0);
  rand::fill(payload);
  if (payload.size() >= 20) {
    payload[0] = 0x00;
    payload[1] = 0x01;
    payload[2] = static_cast<std::uint8_t>(((payload.size() - 20) >> 8u) & 0xFFu);
    payload[3] = static_cast<std::uint8_t>((payload.size() - 20) & 0xFFu);
    payload[4] = 0x21;
    payload[5] = 0x12;
    payload[6] = 0xA4;
    payload[7] = 0x42;
  }
  return payload;
}

}  // namespace

std::uint16_t AutoTtl::probe_udp_len(std::uint8_t ttl) {
  return static_cast<std::uint16_t>(k_probe_udp_base + k_probe_udp_step * ttl);
}

AutoTtl::Endpoint AutoTtl::endpoint_of(const pkt::PktView& view, bool source) {
  Endpoint endpoint;
  endpoint.version = view.version;
  if (view.version == pkt::IpVersion::v4) {
    const auto address = source ? pkt::ipv4_src(view.bytes) : pkt::ipv4_dst(view.bytes);
    if (address.size() >= 4) {
      std::copy_n(address.begin(), 4, endpoint.address.begin());
    }
    return endpoint;
  }
  const auto address = source ? pkt::ipv6_src(view.bytes) : pkt::ipv6_dst(view.bytes);
  if (address.size() >= 16) {
    std::copy_n(address.begin(), 16, endpoint.address.begin());
  }
  return endpoint;
}

AutoTtl::Endpoint AutoTtl::subnet_of(const Endpoint& endpoint) {
  Endpoint subnet = endpoint;
  if (endpoint.version == pkt::IpVersion::v4) {
    subnet.address[3] = 0;
  } else {
    for (std::size_t i = 8; i < 16; ++i) {
      subnet.address[i] = 0;
    }
  }
  return subnet;
}

bool AutoTtl::same_subnet(const Endpoint& left, const Endpoint& right) {
  return left.version == right.version && left.address == right.address;
}

AutoTtl::Cache* AutoTtl::find_cache(const Endpoint& subnet) {
  for (Cache& entry : cache_) {
    if (same_subnet(entry.subnet, subnet)) {
      return &entry;
    }
  }
  return nullptr;
}

const AutoTtl::Cache* AutoTtl::find_cache(const Endpoint& subnet) const {
  for (const Cache& entry : cache_) {
    if (same_subnet(entry.subnet, subnet)) {
      return &entry;
    }
  }
  return nullptr;
}

std::optional<std::uint8_t> AutoTtl::learned(const pkt::PktView& view, std::uint64_t now_ms) const {
  if (view.l4 != pkt::L4Proto::udp) {
    return std::nullopt;
  }
  const Cache* entry = find_cache(subnet_of(endpoint_of(view, false)));
  if (entry == nullptr || entry->ttl == 0 || entry->expires_ms <= now_ms) {
    return std::nullopt;
  }
  return entry->ttl;
}

bool AutoTtl::plan(const pkt::PktView& view, std::uint64_t now_ms, std::uint8_t max_ttl,
                   std::vector<Probe>& out) {
  out.clear();
  if (view.l4 != pkt::L4Proto::udp) {
    return false;
  }
  if (max_ttl < k_min_probe_ttl) {
    max_ttl = k_min_probe_ttl;
  }
  if (max_ttl > k_max_probe_ttl) {
    max_ttl = k_max_probe_ttl;
  }
  const Endpoint dst = endpoint_of(view, false);
  const Endpoint subnet = subnet_of(dst);
  Cache* entry = find_cache(subnet);
  if (entry != nullptr) {
    if (entry->ttl != 0 && entry->expires_ms > now_ms) {
      return false;
    }
    if (now_ms < entry->last_attempt_ms || now_ms - entry->last_attempt_ms < k_retry_ms) {
      return false;
    }
  }
  for (const Pending& pending : pending_) {
    if (pending.expires_ms > now_ms && same_subnet(subnet_of(pending.dst), subnet)) {
      return false;
    }
  }
  for (std::uint8_t ttl = k_min_probe_ttl; ttl <= max_ttl; ++ttl) {
    const std::uint16_t udp_len = probe_udp_len(ttl);
    out.push_back(Probe{ttl, udp_len, make_stun_probe(udp_len)});
  }
  return !out.empty();
}

void AutoTtl::arm(const pkt::PktView& view, const std::vector<Probe>& probes,
                  std::uint64_t now_ms) {
  if (view.l4 != pkt::L4Proto::udp || probes.empty()) {
    return;
  }
  pending_.erase(
      std::remove_if(pending_.begin(), pending_.end(),
                     [now_ms](const Pending& item) { return item.expires_ms <= now_ms; }),
      pending_.end());
  const Endpoint dst = endpoint_of(view, false);
  const Endpoint subnet = subnet_of(dst);
  Cache* entry = find_cache(subnet);
  if (entry == nullptr) {
    cache_.push_back(Cache{subnet, 0, 0, 0});
    entry = &cache_.back();
  }
  entry->last_attempt_ms = now_ms;
  const std::uint16_t dport = static_cast<std::uint16_t>((view.bytes[view.l4_offset + 2] << 8u) |
                                                         view.bytes[view.l4_offset + 3]);
  for (const Probe& probe : probes) {
    pending_.push_back(Pending{dst, dport, probe.udp_len, probe.ttl, now_ms + k_pending_ms});
  }
}

bool AutoTtl::on_icmp(const pkt::PktView& view, std::uint64_t now_ms, Learn* learn) {
  Quote quote;
  std::array<std::uint8_t, 16> router{};
  if (!parse_quote(view, quote, router)) {
    return false;
  }
  const Endpoint dst{quote.version, quote.dst};
  for (auto it = pending_.begin(); it != pending_.end(); ++it) {
    if (it->expires_ms <= now_ms) {
      continue;
    }
    if (it->dst.version != quote.version || it->dst.address != quote.dst ||
        it->dport != quote.dport || it->udp_len != quote.udp_len) {
      continue;
    }
    const std::uint8_t hop = it->ttl;
    const bool provider = is_provider_router(quote.version, router, hop);
    pending_.erase(it);

    Learn result;
    result.sent_ttl = hop;
    result.hop = hop;
    result.provider = provider;
    result.router = ip_text(quote.version, router);
    if (provider) {
      const Endpoint subnet = subnet_of(dst);
      Cache* entry = find_cache(subnet);
      if (entry == nullptr) {
        cache_.push_back(Cache{subnet, 0, 0, 0});
        entry = &cache_.back();
      }
      const std::uint8_t candidate = static_cast<std::uint8_t>(hop + 1);
      if (entry->ttl == 0 || candidate > entry->ttl) {
        entry->ttl = candidate;
      }
      entry->expires_ms = now_ms + k_cache_ms;
      result.learned_ttl = entry->ttl;
    }
    if (learn != nullptr) {
      *learn = std::move(result);
    }
    return true;
  }
  return false;
}

bool AutoTtl::is_provider_router(pkt::IpVersion version,
                                 const std::array<std::uint8_t, 16>& address, std::uint8_t hop) {
  if (hop < k_min_provider_hop) {
    return false;
  }
  if (version == pkt::IpVersion::v4) {
    const std::uint8_t first = address[0];
    const std::uint8_t second = address[1];
    if (first == 10 || first == 127 || first == 0) {
      return true;
    }
    if (first == 172 && second >= 16 && second <= 31) {
      return true;
    }
    if (first == 192 && second == 168) {
      return true;
    }
    if (first == 100 && second >= 64 && second <= 127) {
      return true;
    }
    if (first == 169 && second == 254) {
      return true;
    }
    return false;
  }
  if (address[0] == 0xFE && (address[1] & 0xC0u) == 0x80u) {
    return true;  // link-local
  }
  if ((address[0] & 0xFEu) == 0xFCu) {
    return true;  // ULA
  }
  return address[0] == 0 && address[1] == 0 && address[2] == 0 && address[3] == 0 &&
         address[4] == 0 && address[5] == 0 && address[6] == 0 && address[7] == 0 &&
         address[8] == 0 && address[9] == 0 && address[10] == 0 && address[11] == 0 &&
         address[12] == 0 && address[13] == 0 && address[14] == 0 && address[15] == 1;
}

}  // namespace kestrel::engine
