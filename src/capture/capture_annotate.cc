#include "capture/capture_annotate.h"

#include <string>
#include <string_view>

#include "engine/reason.h"
#include "util/str.h"

namespace kestrel::capture {

namespace {

void append(std::string& out, std::string_view key, std::string_view value) {
  if (value.empty()) {
    return;
  }
  if (!out.empty()) {
    out.push_back(' ');
  }
  out.append(key);
  out.push_back('=');
  out.append(value);
}

}  // namespace

std::string annotate(bool egress, const engine::Explanation& decision) {
  std::string out;
  append(out, "dir", egress ? "out" : "in");
  append(out, "reason", engine::to_string(decision.reason));
  append(out, "flow", decision.flow);
  append(out, "host", decision.host);
  append(out, "strategy", decision.strategy);
  if (decision.emissions > 0) {
    append(out, "emissions", str::from_u64(decision.emissions));
  }
  append(out, "detail", decision.detail);
  return out;
}

std::string annotate(bool egress, std::string_view detail) {
  std::string out;
  append(out, "dir", egress ? "out" : "in");
  append(out, "reason", "none");
  append(out, "detail", detail);
  return out;
}

}  // namespace kestrel::capture
