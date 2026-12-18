#include "engine/reason.h"

#include <array>
#include <cstddef>
#include <string_view>

namespace kestrel::engine {

namespace {

struct ReasonText {
  std::string_view code;
  std::string_view hint;
};

constexpr std::array<ReasonText, 22> k_reasons = {{
    {"none", ""},
    {"ingress", "incoming packet; phase 5 decisions are egress-only"},
    {"no_payload", "no application data in this packet"},
    {"not_handled_protocol", "protocol is not TLS/HTTP yet"},
    {"no_strategy", "no strategy matched: check l7/ports/hosts in the profile"},
    {"hello_incomplete", "waiting for more ClientHello bytes (HOLD)"},
    {"hello_malformed", "ClientHello is malformed; pass-through"},
    {"gap", "sequence gap during reassembly; pass-through"},
    {"hold_timeout", "ClientHello did not arrive in time; pass-through"},
    {"plan_not_built", "strategy step could not resolve a position"},
    {"strategy_applied", "strategy applied, replacement packets emitted"},
    {"retransmit_resplit", "kernel retransmit re-split to keep the stream split"},
    {"shield_drop", "inbound RST/ICMP caused by our fake dropped by shield"},
    {"fake_leak", "an ACK covers the fake sequence: fake reached the server"},
    {"fallback_switch", "previous strategy failed for this host, switched"},
    {"limit_reached", "a safety limit was reached; pass-through"},
    {"error", "internal error; pass-through"},
    {"injected_rst", "RST with an invalid checksum or payload: injected by DPI, dropped"},
    {"injected_redirect", "ICMP redirect dropped: redirects are never legitimate here"},
    {"blocked", "datagram blocked on purpose (quic-block): the client falls back to TCP"},
    {"voice_rearm", "voice guard: outgoing UDP continues but incoming stalled; re-arming udp-fake"},
    {"auto_ttl", "auto TTL probe reply: ICMP Time Exceeded matched; learned provider hop"},
}};

}  // namespace

std::string_view to_string(Reason reason) {
  const auto index = static_cast<std::size_t>(reason);
  return index < k_reasons.size() ? k_reasons[index].code : "error";
}

std::string_view hint(Reason reason) {
  const auto index = static_cast<std::size_t>(reason);
  return index < k_reasons.size() ? k_reasons[index].hint : "";
}

}  // namespace kestrel::engine
