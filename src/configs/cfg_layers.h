#pragma once

#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "configs/cfg_model.h"

namespace kestrel::cfg {

// Values that may override the built-in defaults. Parsing lives in cfg_cli.h;
// validation lives in cfg_compile.h so there is exactly one validator.
struct CliOverrides {
  std::optional<std::string> table;
  std::optional<std::uint16_t> queue_out;
  std::optional<std::uint16_t> queue_in;
  std::optional<bool> fail_open;
  std::optional<std::uint8_t> fake_ttl;
  std::optional<log::Level> log_level;
  std::optional<log::Format> log_format;
};

struct LayeredConfig {
  Config config;
  // Where each top-level field came from: "default", "env", "file" or "cli".
  // Printed by `kestrel config print --sources` in a later phase.
  std::vector<std::pair<std::string, std::string>> sources;
};

// Applies overrides on top of `base`, recording the source of each field.
[[nodiscard]] LayeredConfig apply_cli(Config base, const CliOverrides& overrides);

}  // namespace kestrel::cfg
