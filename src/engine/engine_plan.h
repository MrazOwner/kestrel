#pragma once

#include <cstddef>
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
  // Sleep after the first emission (fake) before sending the real segments.
  std::uint32_t delay_after_first_us{0};
  // Number of fake packets the plan contains (reported as fakes_armed).
  std::size_t fakes{0};
  // Bytes added to the client byte stream by the plan (tlsrec: +5 per record
  // split). The pipeline uses it to arm seq/ack translation for the flow.
  std::uint32_t seq_delta{0};
  std::string reason;
};

}  // namespace kestrel::engine
