#pragma once

#include "configs/cfg_model.h"

namespace kestrel::cfg {

// Built-in configuration used when no config file is given. Mirrors the
// conservative defaults documented in docs/architecture.md §9.
[[nodiscard]] Config make_default();

}  // namespace kestrel::cfg
