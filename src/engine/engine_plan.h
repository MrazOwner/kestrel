#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace kestrel::engine {

struct Emission {
  std::vector<std::uint8_t> bytes;
};

// What the executor must do after a decision. Emissions are transactional: send
// them first; if any send fails, accept the original packets instead of dropping.
struct PendingPlan {
  std::vector<Emission> emissions;
  // Held nfqueue ids that must be dropped once emissions are on the wire.
  std::vector<std::uint32_t> drop_ids;
  // Held ids that are accepted as-is (stream continuation bytes).
  std::vector<std::uint32_t> accept_ids;
  std::string reason;
};

}  // namespace kestrel::engine
