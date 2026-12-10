#pragma once

#include "packets/pkt.h"

namespace kestrel::engine {

// What an inbound packet tells us about the strategy that was applied.
enum class InboundSignal : unsigned char {
  ignore = 0,
  data = 1,   // server sent application data: the strategy worked
  reset = 2,  // server (or DPI) reset the connection: likely failure
};

class Watch {
 public:
  [[nodiscard]] static InboundSignal classify(const pkt::PktView& view);
};

}  // namespace kestrel::engine
