#include "nfqueue/nft_rules.h"

#include <algorithm>
#include <string>
#include <vector>

#include "util/str.h"

namespace kestrel::nfq {

namespace {

std::string port_set(const std::vector<std::uint16_t>& ports) {
  std::string out;
  for (std::size_t i = 0; i < ports.size(); ++i) {
    if (i != 0) {
      out.append(", ");
    }
    out.append(str::from_u64(ports[i]));
  }
  return out;
}

// UDP/QUIC strategies: exact ports and ranges (quic-block / UDP ipfrag need the
// datagrams in the queue).
std::string udp_port_set(const cfg::Config& config) {
  std::vector<std::string> entries;
  for (const cfg::Strategy& strategy : config.strategies) {
    if (strategy.l7 != cfg::L7::quic && strategy.l7 != cfg::L7::udp &&
        strategy.l7 != cfg::L7::stun && strategy.l7 != cfg::L7::rtp) {
      continue;
    }
    for (const std::uint16_t port : strategy.dports) {
      entries.push_back(str::from_u64(port));
    }
    for (const cfg::DportRange& range : strategy.dport_ranges) {
      entries.push_back(str::from_u64(range.first) + "-" + str::from_u64(range.last));
    }
  }
  std::sort(entries.begin(), entries.end());
  entries.erase(std::unique(entries.begin(), entries.end()), entries.end());
  std::string out;
  for (std::size_t i = 0; i < entries.size(); ++i) {
    if (i != 0) {
      out.append(", ");
    }
    out.append(entries[i]);
  }
  return out;
}

// Inbound UDP replies are only needed by voice_guard, and only for flows
// whose strategy uses first-only udp-fake. Queueing all inbound UDP would add
// avoidable cost for every QUIC/STUN response.
std::string voice_inbound_port_set(const cfg::Config& config) {
  if (!config.voice_guard.enabled) {
    return {};
  }
  std::vector<std::string> entries;
  for (const cfg::Strategy& strategy : config.strategies) {
    const bool first_fake =
        std::any_of(strategy.steps.begin(), strategy.steps.end(), [](const cfg::Step& step) {
          return (step.kind == cfg::StepKind::udp_fake || step.kind == cfg::StepKind::udp_morph) &&
                 step.first;
        });
    if (!first_fake) {
      continue;
    }
    for (const std::uint16_t port : strategy.dports) {
      entries.push_back(str::from_u64(port));
    }
    for (const cfg::DportRange& range : strategy.dport_ranges) {
      entries.push_back(str::from_u64(range.first) + "-" + str::from_u64(range.last));
    }
  }
  std::sort(entries.begin(), entries.end());
  entries.erase(std::unique(entries.begin(), entries.end()), entries.end());
  std::string out;
  for (std::size_t i = 0; i < entries.size(); ++i) {
    if (i != 0) {
      out.append(", ");
    }
    out.append(entries[i]);
  }
  return out;
}

// Inbound TCP data for strategies that rewrite the client byte stream with
// tlsrec: server ACK numbers must be translated back before reaching the
// client. Only the destination ports of tlsrec strategies are queued.
std::string tlsrec_inbound_port_set(const cfg::Config& config) {
  std::vector<std::string> entries;
  for (const cfg::Strategy& strategy : config.strategies) {
    const bool uses_tlsrec =
        std::any_of(strategy.steps.begin(), strategy.steps.end(),
                    [](const cfg::Step& step) { return step.kind == cfg::StepKind::tlsrec; });
    if (!uses_tlsrec) {
      continue;
    }
    for (const std::uint16_t port : strategy.dports) {
      entries.push_back(str::from_u64(port));
    }
    for (const cfg::DportRange& range : strategy.dport_ranges) {
      entries.push_back(str::from_u64(range.first) + "-" + str::from_u64(range.last));
    }
  }
  std::sort(entries.begin(), entries.end());
  entries.erase(std::unique(entries.begin(), entries.end()), entries.end());
  std::string out;
  for (std::size_t i = 0; i < entries.size(); ++i) {
    if (i != 0) {
      out.append(", ");
    }
    out.append(entries[i]);
  }
  return out;
}

std::vector<std::uint16_t> strategy_ports(const cfg::Config& config) {
  std::vector<std::uint16_t> ports;
  for (const cfg::Strategy& strategy : config.strategies) {
    ports.insert(ports.end(), strategy.dports.begin(), strategy.dports.end());
  }
  std::sort(ports.begin(), ports.end());
  ports.erase(std::unique(ports.begin(), ports.end()), ports.end());
  return ports;
}

}  // namespace

std::string render_ruleset(const cfg::Config& config) {
  const std::string& table = config.table;
  const std::string queue_out = str::from_u64(config.queues.out);
  const std::string queue_in = str::from_u64(config.queues.in);

  std::string out;
  out.reserve(1024);

  // Start from a clean table: `destroy` is idempotent and also cleans up rules
  // left behind by a previous crash.
  out.append("destroy table inet ");
  out.append(table);
  out.append("\nadd table inet ");
  out.append(table);
  out.push_back('\n');

  // Egress: postrouting after source NAT (srcnat is priority 100), so raw
  // injections must carry the already NATed source address.
  out.append("add chain inet ");
  out.append(table);
  out.append(" out { type filter hook postrouting priority ");
  out.append(str::from_u64(static_cast<std::uint64_t>(k_egress_priority)));
  out.append("; policy accept; }\n");

  // Raw output: our injected packets must never be tracked by conntrack (a fake
  // sharing the 5-tuple would corrupt the real connection's state), and the
  // mark also exempts them from the egress queue.
  out.append("add chain inet ");
  out.append(table);
  out.append(" raw_out { type filter hook output priority raw; policy accept; }\n");
  out.append("add rule inet ");
  out.append(table);
  out.append(" raw_out meta mark & 0x40000000 != 0 notrack accept\n");

  // Ingress: raw hook, before conntrack, for replies the shield will need.
  out.append("add chain inet ");
  out.append(table);
  out.append(" in { type filter hook input priority raw; policy accept; }\n");

  // Inbound TCP data for tlsrec translation runs at prerouting raw so the
  // rewritten ACK is what conntrack and the client stack see. The dynamic sets
  // hold the client-side 5-tuples that actually use tlsrec, so unrelated HTTPS
  // flows are not dragged through userspace.
  const std::string tlsrec_inbound_ports = tlsrec_inbound_port_set(config);
  if (!tlsrec_inbound_ports.empty()) {
    out.append("add set inet ");
    out.append(table);
    out.append(
        " tlsrec_flows4 { type ipv4_addr . inet_service; flags dynamic,timeout; "
        "timeout 1h; }\n");
    out.append("add set inet ");
    out.append(table);
    out.append(
        " tlsrec_flows6 { type ipv6_addr . inet_service; flags dynamic,timeout; "
        "timeout 1h; }\n");
    out.append("add chain inet ");
    out.append(table);
    out.append(" in_pre { type filter hook prerouting priority raw; policy accept; }\n");
  }

  // Kestrel's own raw packets must never re-enter the queue (requeue loop).
  out.append("add rule inet ");
  out.append(table);
  out.append(" out meta mark & 0x40000000 != 0 accept\n");

  // One deduplicated port rule for all strategies. With no ports at all the
  // rule must match "any TCP" via `meta l4proto tcp`: a bare `tcp` keyword is
  // not a valid expression in nftables.
  const std::vector<std::uint16_t> ports = strategy_ports(config);
  out.append("add rule inet ");
  out.append(table);
  if (ports.empty()) {
    out.append(" out meta l4proto tcp");
  } else {
    out.append(" out tcp dport { ");
    out.append(port_set(ports));
    out.append(" }");
  }
  out.append(" counter queue num ");
  out.append(queue_out);
  out.append(" bypass\n");

  // UDP/QUIC datagrams for strategies that explicitly opt in.
  const std::string udp_ports = udp_port_set(config);
  if (!udp_ports.empty()) {
    out.append("add rule inet ");
    out.append(table);
    out.append(" out udp dport { ");
    out.append(udp_ports);
    out.append(" } counter queue num ");
    out.append(queue_out);
    out.append(" bypass\n");
  }

  // Ingress observations only: RST and ICMP errors are what the leak detector
  // and the shield consume. Ordinary inbound traffic stays in the kernel.
  out.append("add rule inet ");
  out.append(table);
  out.append(" in tcp flags & (rst) != 0 counter queue num ");
  out.append(queue_in);
  out.append(" bypass\n");

  if (!tlsrec_inbound_ports.empty()) {
    out.append("add rule inet ");
    out.append(table);
    out.append(" in_pre ip daddr . tcp dport @tlsrec_flows4 tcp sport { ");
    out.append(tlsrec_inbound_ports);
    out.append(" } counter queue num ");
    out.append(queue_in);
    out.append(" bypass\n");
    out.append("add rule inet ");
    out.append(table);
    out.append(" in_pre ip6 daddr . tcp dport @tlsrec_flows6 tcp sport { ");
    out.append(tlsrec_inbound_ports);
    out.append(" } counter queue num ");
    out.append(queue_in);
    out.append(" bypass\n");
  }

  const std::string voice_inbound_ports = voice_inbound_port_set(config);
  if (!voice_inbound_ports.empty()) {
    out.append("add rule inet ");
    out.append(table);
    out.append(" in udp sport { ");
    out.append(voice_inbound_ports);
    out.append(" } counter queue num ");
    out.append(queue_in);
    out.append(" bypass\n");
  }

  out.append("add rule inet ");
  out.append(table);
  out.append(" in icmp type destination-unreachable counter queue num ");
  out.append(queue_in);
  out.append(" bypass\n");

  out.append("add rule inet ");
  out.append(table);
  out.append(" in icmp type time-exceeded counter queue num ");
  out.append(queue_in);
  out.append(" bypass\n");

  out.append("add rule inet ");
  out.append(table);
  out.append(" in icmp type redirect counter queue num ");
  out.append(queue_in);
  out.append(" bypass\n");

  out.append("add rule inet ");
  out.append(table);
  out.append(" in icmpv6 type nd-redirect counter queue num ");
  out.append(queue_in);
  out.append(" bypass\n");

  out.append("add rule inet ");
  out.append(table);
  out.append(
      " in icmpv6 type { destination-unreachable, packet-too-big, time-exceeded } counter queue "
      "num ");
  out.append(queue_in);
  out.append(" bypass\n");

  return out;
}

std::string render_destroy(const std::string& table) {
  return "destroy table inet " + table + "\n";
}

}  // namespace kestrel::nfq
