#pragma once

#include <string>

#include "configs/cfg_model.h"

namespace kestrel::cfg {

// Canonical, stable rendering of a resolved config. Its bytes are hashed to
// produce CompiledConfig::hash and compared by golden tests, so changing the
// format is a contract change.
[[nodiscard]] std::string dump_text(const Config& config);

// Machine-readable rendering used by `kestrel config print --json`.
[[nodiscard]] std::string dump_json(const Config& config);

// Static description of the configuration schema (`kestrel config schema`).
[[nodiscard]] std::string schema_json();

}  // namespace kestrel::cfg
