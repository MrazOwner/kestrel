#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "log/log_event.h"
#include "log/log_level.h"

namespace kestrel::log {

struct Field {
  std::string key;
  std::string value;
};

struct Record {
  std::string ts;
  Level level{Level::info};
  Sub sub{Sub::app};
  Event event{Event::app_start};
  std::string msg;
  std::vector<Field> fields;
};

// Escapes a byte string for inclusion in a JSON string literal. UTF-8 bytes are
// passed through untouched; control characters are escaped.
[[nodiscard]] std::string json_escape(std::string_view text);

[[nodiscard]] std::string format_pretty(const Record& record, bool color);
[[nodiscard]] std::string format_plain(const Record& record);
[[nodiscard]] std::string format_json(const Record& record);

}  // namespace kestrel::log
