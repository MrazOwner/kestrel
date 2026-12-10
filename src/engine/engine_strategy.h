#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "configs/cfg_model.h"
#include "engine/engine_match.h"
#include "util/result.h"

namespace kestrel::engine {

// A strategy compiled from the frozen config model. Keeping a compiled view
// means matching never re-parses config strings and the daemon can log names
// without touching the config object.
struct CompiledStrategy {
  std::size_t index{0};
  std::string name;
  cfg::L7 l7{cfg::L7::any};
  std::vector<std::uint16_t> dports;
  std::vector<std::string> hosts;
  std::vector<cfg::Step> steps;
};

class Profile {
 public:
  [[nodiscard]] static Result<Profile> compile(const cfg::Config& config);

  [[nodiscard]] const CompiledStrategy* match(const MatchInput& input) const;
  [[nodiscard]] std::vector<std::size_t> candidates(const MatchInput& input) const;
  [[nodiscard]] const CompiledStrategy* by_index(std::size_t index) const;
  [[nodiscard]] std::size_t size() const {
    return strategies_.size();
  }

 private:
  std::vector<CompiledStrategy> strategies_;
};

}  // namespace kestrel::engine
