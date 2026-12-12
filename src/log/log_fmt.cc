#include "log/log_fmt.h"

#include <array>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

namespace kestrel::log {

namespace {

constexpr std::array<std::string_view, k_level_count> k_colors = {
    "\x1b[31m", "\x1b[33m", "\x1b[32m", "\x1b[34m", "\x1b[90m"};
constexpr std::string_view k_reset = "\x1b[0m";

void append_level(std::string& out, Level level, bool color) {
  if (color) {
    out.append(k_colors[static_cast<std::uint8_t>(level)]);
  }
  out.append(to_string(level));
  if (color) {
    out.append(k_reset);
  }
}

void append_sub(std::string& out, Sub sub) {
  const std::string_view name = to_string(sub);
  out.append(name);
  for (std::size_t i = name.size(); i < 4; ++i) {
    out.push_back(' ');
  }
}

void append_fields(std::string& out, const std::vector<Field>& fields) {
  for (const Field& field : fields) {
    out.push_back(' ');
    out.append(field.key);
    out.push_back('=');
    out.append(field.value);
  }
}

}  // namespace

std::string json_escape(std::string_view text) {
  static constexpr char k_hex[] = "0123456789abcdef";
  std::string out;
  out.reserve(text.size() + 8);
  for (const char raw : text) {
    const unsigned byte = static_cast<unsigned char>(raw);
    switch (raw) {
      case '"':
        out.append("\\\"");
        break;
      case '\\':
        out.append("\\\\");
        break;
      case '\n':
        out.append("\\n");
        break;
      case '\r':
        out.append("\\r");
        break;
      case '\t':
        out.append("\\t");
        break;
      case '\b':
        out.append("\\b");
        break;
      case '\f':
        out.append("\\f");
        break;
      default:
        if (byte < 0x20) {
          out.append("\\u00");
          out.push_back(k_hex[byte >> 4u]);
          out.push_back(k_hex[byte & 0x0Fu]);
        } else {
          out.push_back(static_cast<char>(byte));
        }
        break;
    }
  }
  return out;
}

std::string format_pretty(const Record& record, bool color) {
  std::string out;
  out.reserve(record.ts.size() + record.msg.size() + 32);
  out.append(record.ts);
  out.push_back(' ');
  append_level(out, record.level, color);
  out.push_back(' ');
  append_sub(out, record.sub);
  out.append(record.msg);
  append_fields(out, record.fields);
  return out;
}

std::string format_plain(const Record& record) {
  std::string out;
  out.reserve(record.ts.size() + record.msg.size() + 48);
  out.append(record.ts);
  out.push_back(' ');
  out.append(to_json(record.level));
  out.push_back(' ');
  out.append(to_string(record.sub));
  out.push_back(' ');
  out.append(event_name(record.event));
  out.push_back(' ');
  out.append(record.msg);
  append_fields(out, record.fields);
  return out;
}

std::string format_json(const Record& record) {
  std::string out;
  out.reserve(record.ts.size() + record.msg.size() + 96);
  out.append("{\"ts\":\"");
  out.append(json_escape(record.ts));
  out.append("\",\"lvl\":\"");
  out.append(to_json(record.level));
  out.append("\",\"sub\":\"");
  out.append(to_string(record.sub));
  out.append("\",\"event\":\"");
  out.append(event_name(record.event));
  out.append("\",\"msg\":\"");
  out.append(json_escape(record.msg));
  out.append("\",\"kv\":{");
  for (std::size_t i = 0; i < record.fields.size(); ++i) {
    if (i != 0) {
      out.push_back(',');
    }
    out.push_back('"');
    out.append(json_escape(record.fields[i].key));
    out.append("\":\"");
    out.append(json_escape(record.fields[i].value));
    out.push_back('"');
  }
  out.append("}}");
  return out;
}

}  // namespace kestrel::log
