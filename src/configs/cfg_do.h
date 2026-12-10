#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include "configs/cfg_model.h"
#include "util/result.h"

namespace kestrel::cfg {

// Position of a DSL syntax error inside the `do` string.
struct DoError {
  std::size_t offset{0};
  std::string message;
};

// Parses the pipeline DSL:
//   fake(ttl=4, sni='google.com', fool=badsum+md5sig) -> tlsrec(at=sni) -> disorder(sni+1)
// No exceptions, precise error offsets, strict unknown-key handling.
[[nodiscard]] Result<std::vector<Step>> parse_do(std::string_view text, DoError& error);

// Inverse of parse_do, used by `kestrel config print` for a round-trippable dump.
[[nodiscard]] std::string serialize_do(const std::vector<Step>& steps);

}  // namespace kestrel::cfg
