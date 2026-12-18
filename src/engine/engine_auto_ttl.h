#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "packets/pkt.h"

namespace kestrel::engine {

// Learns a safe fake TTL for a UDP destination by sending small probes with
// increasing TTL and correlating the returning ICMP Time Exceeded messages.
//
// Probes use the same 5-tuple as the real flow (so NAT mappings exist) and
// unique UDP lengths; ICMP errors quote only the IP header and the first 8
// bytes of the UDP header, so the UDP length is the reliable probe id.
// A router that reports a private/CGNAT address at hop >= 3 is treated as part
// of the provider path; auto TTL = highest such hop + 1. No reply means the
// caller keeps its configured ttl range (best-effort, never a hard dependency).
class AutoTtl {
 public:
  struct Probe {
    std::uint8_t ttl{0};
    std::uint16_t udp_len{0};
    std::vector<std::uint8_t> payload;
  };

  struct Learn {
    std::uint8_t sent_ttl{0};
    std::uint8_t hop{0};
    bool provider{false};
    std::uint8_t learned_ttl{0};
    std::string router;
  };

  // Returns the cached TTL for the destination subnet, if fresh.
  [[nodiscard]] std::optional<std::uint8_t> learned(const pkt::PktView& view,
                                                    std::uint64_t now_ms) const;

  // Fills `out` with one probe per TTL 2..max_ttl when the cache is missing or
  // stale and no sweep is in flight. Does not arm anything until arm().
  [[nodiscard]] bool plan(const pkt::PktView& view, std::uint64_t now_ms, std::uint8_t max_ttl,
                          std::vector<Probe>& out);

  // Records the probes as in-flight; must be called only when the plan that
  // carries them was actually built and emitted.
  void arm(const pkt::PktView& view, const std::vector<Probe>& probes, std::uint64_t now_ms);

  // Parses an inbound ICMPv4 Time Exceeded / ICMPv6 Time Exceeded packet and
  // matches the quoted UDP probe. Returns true when a probe was matched.
  [[nodiscard]] bool on_icmp(const pkt::PktView& view, std::uint64_t now_ms,
                             Learn* learn = nullptr);

  [[nodiscard]] static std::uint16_t probe_udp_len(std::uint8_t ttl);

  [[nodiscard]] static bool is_provider_router(pkt::IpVersion version,
                                               const std::array<std::uint8_t, 16>& address,
                                               std::uint8_t hop);

 private:
  struct Endpoint {
    pkt::IpVersion version{pkt::IpVersion::v4};
    std::array<std::uint8_t, 16> address{};
  };

  struct Pending {
    Endpoint dst;
    std::uint16_t dport{0};
    std::uint16_t udp_len{0};
    std::uint8_t ttl{0};
    std::uint64_t expires_ms{0};
  };

  struct Cache {
    Endpoint subnet;
    std::uint8_t ttl{0};
    std::uint64_t expires_ms{0};
    std::uint64_t last_attempt_ms{0};
  };

  [[nodiscard]] static Endpoint endpoint_of(const pkt::PktView& view, bool source);
  [[nodiscard]] static Endpoint subnet_of(const Endpoint& endpoint);
  [[nodiscard]] static bool same_subnet(const Endpoint& left, const Endpoint& right);
  [[nodiscard]] Cache* find_cache(const Endpoint& subnet);
  [[nodiscard]] const Cache* find_cache(const Endpoint& subnet) const;

  std::vector<Pending> pending_;
  std::vector<Cache> cache_;
};

}  // namespace kestrel::engine
