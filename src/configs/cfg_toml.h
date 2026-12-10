#pragma once

#include <string>
#include <string_view>

#include "configs/cfg_model.h"
#include "util/result.h"

namespace kestrel::cfg {

// Parses a schema-v2 TOML config:
//   schema_version = 2
//   [lists]           youtube = ["youtube.com"] / general = { file = "/path" }
//   [strategy.NAME]   lists = [...], hosts = [...], l7 = "tls", do = "split(sni) -> fake(...)"
// List files are read here (load time), never on the hot path; relative paths
// resolve against the config file directory.
[[nodiscard]] Result<Config> parse_config(std::string_view text, std::string_view path);

[[nodiscard]] Result<Config> load_config_file(const std::string& path);

}  // namespace kestrel::cfg
