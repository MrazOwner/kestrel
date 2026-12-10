#include "engine/engine_watch.h"

#include "packets/pkt_tcp.h"

namespace kestrel::engine {

InboundSignal Watch::classify(const pkt::PktView& view) {
  if (view.l4 != pkt::L4Proto::tcp) {
    return InboundSignal::ignore;
  }
  const auto tcp = pkt::tcp_parse(view.l4_bytes(), view.l3_len - view.l4_offset);
  if (!tcp) {
    return InboundSignal::ignore;
  }
  if (pkt::has_flag(tcp->flags, pkt::TcpFlag::rst)) {
    return InboundSignal::reset;
  }
  if (tcp->payload_len > 0) {
    return InboundSignal::data;
  }
  return InboundSignal::ignore;
}

}  // namespace kestrel::engine
