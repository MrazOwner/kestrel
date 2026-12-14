#include "app/auto_config.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "util/str.h"

namespace kestrel::app::autotool {

bool get_target_do(const std::string& text, const std::string& target, std::string& out,
                   std::string& error) {
  const std::string header = "[strategy." + target + "]";
  std::vector<std::string> lines;
  std::string line;
  for (const char c : text) {
    if (c == '\n') {
      lines.push_back(line);
      line.clear();
    } else {
      line.push_back(c);
    }
  }
  if (!line.empty()) lines.push_back(line);
  std::size_t section = lines.size();
  for (std::size_t i = 0; i < lines.size(); ++i) {
    if (std::string(str::trim(lines[i])) == header) {
      section = i;
      break;
    }
  }
  if (section == lines.size()) {
    error = "target " + header + " is not found in the config";
    return false;
  }
  for (std::size_t i = section + 1; i < lines.size(); ++i) {
    const std::string trimmed(str::trim(lines[i]));
    if (!trimmed.empty() && trimmed.front() == '[') break;
    const std::size_t eq = trimmed.find('=');
    if (eq == std::string::npos) continue;
    if (std::string(str::trim(trimmed.substr(0, eq))) != "do") continue;
    const std::size_t quote = trimmed.find('"', eq);
    if (quote == std::string::npos) {
      error = "target " + header + " has no quoted do value";
      return false;
    }
    std::size_t end = quote + 1;
    for (; end < trimmed.size(); ++end) {
      if (trimmed[end] == '"' && trimmed[end - 1] != '\\') break;
    }
    if (end >= trimmed.size()) {
      error = "target " + header + " has an unterminated do value";
      return false;
    }
    out = trimmed.substr(quote + 1, end - quote - 1);
    return true;
  }
  error = "target " + header + " has no do line";
  return false;
}

std::string toml_escape(std::string_view value) {
  std::string out;
  for (const char c : value) {
    if (c == '\\' || c == '"') {
      out.push_back('\\');
    }
    out.push_back(c);
  }
  return out;
}

bool replace_target_do(std::string& text, const std::string& target, const std::string& new_do,
                       std::string& error) {
  const std::string header = "[strategy." + target + "]";
  std::vector<std::string> lines;
  std::string line;
  for (const char c : text) {
    if (c == '\n') {
      lines.push_back(line);
      line.clear();
    } else {
      line.push_back(c);
    }
  }
  if (!line.empty()) {
    lines.push_back(line);
  }
  std::size_t section = lines.size();
  for (std::size_t i = 0; i < lines.size(); ++i) {
    const std::string trimmed(str::trim(lines[i]));
    if (trimmed == header) {
      section = i;
      break;
    }
  }
  if (section == lines.size()) {
    error = "target " + header + " is not found in the config";
    return false;
  }
  for (std::size_t i = section + 1; i < lines.size(); ++i) {
    const std::string trimmed(str::trim(lines[i]));
    if (!trimmed.empty() && trimmed.front() == '[') {
      break;
    }
    if (trimmed.rfind("do", 0) != 0) {
      continue;
    }
    std::size_t pos = trimmed.find('=');
    if (pos == std::string::npos) {
      continue;
    }
    const std::string key(str::trim(trimmed.substr(0, pos)));
    if (key != "do") {
      continue;
    }
    pos = trimmed.find('"', pos);
    if (pos == std::string::npos) {
      error = "target " + header + " has no quoted do value";
      return false;
    }
    std::size_t end = pos + 1;
    bool escaped = false;
    for (; end < trimmed.size(); ++end) {
      const char c = trimmed[end];
      if (c == '"' && !escaped) {
        break;
      }
      escaped = c == '\\' && !escaped;
      if (c != '\\') {
        escaped = false;
      }
    }
    if (end >= trimmed.size()) {
      error = "target " + header + " has an unterminated do value";
      return false;
    }
    const std::size_t indent = lines[i].find_first_not_of(" \t");
    const std::string prefix = indent == std::string::npos ? "" : lines[i].substr(0, indent);
    lines[i] = prefix + "do = \"" + toml_escape(new_do) + "\"";
    std::string updated;
    for (const std::string& entry : lines) {
      updated += entry;
      updated.push_back('\n');
    }
    text = std::move(updated);
    return true;
  }
  error = "target " + header + " has no do line";
  return false;
}

bool write_file(const std::string& path, const std::string& text, std::string& error) {
  const std::string temp = path + ".tmp";
  std::FILE* file = std::fopen(temp.c_str(), "wb");
  if (file == nullptr) {
    error = "cannot write " + temp;
    return false;
  }
  std::fwrite(text.data(), 1, text.size(), file);
  std::fclose(file);
  if (std::rename(temp.c_str(), path.c_str()) != 0) {
    error = "cannot replace " + path;
    return false;
  }
  return true;
}

}  // namespace kestrel::app::autotool
