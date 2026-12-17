#include "configs/cfg_toml.h"

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "configs/cfg_do.h"
#include "log/log_level.h"
#include "util/str.h"

namespace kestrel::cfg {

namespace {

constexpr std::size_t k_max_config_bytes = std::size_t{1} * 1024 * 1024;

bool is_absolute_path(std::string_view path) {
  if (path.empty()) {
    return false;
  }
  if (path.front() == '/' || path.front() == '\\') {
    return true;
  }
  // Windows drive letter: C:\path or C:/path.
  return path.size() >= 2 && path[1] == ':' &&
         ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z'));
}

std::string directory_of(std::string_view path) {
  const std::size_t slash = path.find_last_of("/\\");
  return slash == std::string_view::npos ? std::string() : std::string(path.substr(0, slash + 1));
}
constexpr std::size_t k_max_list_bytes = std::size_t{8} * 1024 * 1024;
constexpr std::size_t k_max_list_lines = 200'000;
constexpr std::size_t k_max_list_line = 1024;

struct ParseError {
  std::size_t line{0};
  std::size_t column{0};
  std::string message;
};

[[nodiscard]] Error make_error(const ParseError& error) {
  return Error{Err::config, "config: line " + std::to_string(error.line) + ":" +
                                std::to_string(error.column) + ": " + error.message};
}

[[nodiscard]] std::string_view trim(std::string_view text) {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) {
    text.remove_prefix(1);
  }
  while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r')) {
    text.remove_suffix(1);
  }
  return text;
}

[[nodiscard]] std::string lower(std::string_view text) {
  std::string out(text);
  for (char& symbol : out) {
    if (symbol >= 'A' && symbol <= 'Z') {
      symbol = static_cast<char>(symbol - 'A' + 'a');
    }
  }
  return out;
}

[[nodiscard]] bool is_comment_or_empty(std::string_view line) {
  const std::string_view text = trim(line);
  return text.empty() || text.front() == '#';
}

[[nodiscard]] std::optional<std::string> parse_string(std::string_view text, std::size_t& used) {
  used = 0;
  if (text.empty()) {
    return std::nullopt;
  }
  const char quote = text.front();
  if (quote != '"' && quote != '\'') {
    return std::nullopt;
  }
  std::string value;
  std::size_t position = 1;
  while (position < text.size()) {
    const char symbol = text[position];
    if (symbol == quote) {
      used = position + 1;
      return value;
    }
    if (quote == '"' && symbol == '\\') {
      if (position + 1 >= text.size()) {
        return std::nullopt;
      }
      value.push_back(text[position + 1]);
      position += 2;
      continue;
    }
    value.push_back(symbol);
    ++position;
  }
  return std::nullopt;  // unterminated
}

// Parses a bracketed array of strings or integers. Returns item end offsets for
// precise error columns.
[[nodiscard]] std::optional<std::vector<std::string>> parse_array(std::string_view text,
                                                                  std::size_t& used) {
  used = 0;
  if (text.empty() || text.front() != '[') {
    return std::nullopt;
  }
  std::vector<std::string> items;
  std::size_t position = 1;
  for (;;) {
    while (position < text.size() &&
           (text[position] == ' ' || text[position] == '\t' || text[position] == ',')) {
      ++position;
    }
    if (position >= text.size()) {
      return std::nullopt;
    }
    if (text[position] == ']') {
      used = position + 1;
      return items;
    }
    std::size_t item_used = 0;
    if (const auto quoted = parse_string(text.substr(position), item_used); quoted.has_value()) {
      items.push_back(*quoted);
      position += item_used;
      continue;
    }
    const std::size_t start = position;
    while (position < text.size() && text[position] != ',' && text[position] != ']' &&
           text[position] != ' ' && text[position] != '\t') {
      ++position;
    }
    const std::string_view token = text.substr(start, position - start);
    if (token.empty()) {
      return std::nullopt;
    }
    items.emplace_back(token);
  }
}

[[nodiscard]] std::optional<std::string> parse_inline_file(std::string_view text,
                                                           std::size_t& used) {
  used = 0;
  if (text.empty() || text.front() != '{') {
    return std::nullopt;
  }
  const std::size_t close = text.find('}');
  if (close == std::string_view::npos) {
    return std::nullopt;
  }
  const std::string_view body = trim(text.substr(1, close - 1));
  const std::size_t eq = body.find('=');
  if (eq == std::string_view::npos || trim(body.substr(0, eq)) != "file") {
    return std::nullopt;
  }
  std::size_t string_used = 0;
  auto file = parse_string(trim(body.substr(eq + 1)), string_used);
  if (!file.has_value()) {
    return std::nullopt;
  }
  used = close + 1;
  return file;
}

[[nodiscard]] bool looks_like_net(std::string_view token) {
  if (token.find(':') != std::string_view::npos) {
    return true;  // IPv6
  }
  if (token.find('/') != std::string_view::npos) {
    return true;
  }
  // Dotted quad: four numeric parts.
  int parts = 0;
  std::size_t position = 0;
  while (position <= token.size()) {
    const std::size_t dot = token.find('.', position);
    const std::string_view part = token.substr(
        position, dot == std::string_view::npos ? std::string_view::npos : dot - position);
    if (part.empty()) {
      return false;
    }
    for (const char symbol : part) {
      if (symbol < '0' || symbol > '9') {
        return false;
      }
    }
    ++parts;
    if (dot == std::string_view::npos) {
      break;
    }
    position = dot + 1;
  }
  return parts == 4;
}

[[nodiscard]] bool valid_net(std::string_view token) {
  std::string_view address = token;
  std::uint32_t prefix = 0;
  const std::size_t slash = token.find('/');
  if (slash != std::string_view::npos) {
    address = token.substr(0, slash);
    const auto parsed = str::parse_u64(token.substr(slash + 1));
    if (!parsed.has_value() || *parsed > 128) {
      return false;
    }
    prefix = static_cast<std::uint32_t>(*parsed);
  } else {
    prefix = token.find(':') != std::string_view::npos ? 128u : 32u;
  }
  if (address.find(':') != std::string_view::npos) {
    // IPv6: rough validation of hex groups.
    int groups = 1;
    for (const char symbol : address) {
      if (symbol == ':') {
        ++groups;
        continue;
      }
      const bool hex = (symbol >= '0' && symbol <= '9') || (symbol >= 'a' && symbol <= 'f') ||
                       (symbol >= 'A' && symbol <= 'F');
      if (!hex) {
        return false;
      }
    }
    return groups >= 3 && groups <= 8 && prefix <= 128;
  }
  // IPv4 dotted quad.
  const std::string_view ipv4 = address;
  int parts = 0;
  std::size_t position = 0;
  while (position <= ipv4.size()) {
    const std::size_t dot = ipv4.find('.', position);
    const std::string_view part = ipv4.substr(
        position, dot == std::string_view::npos ? std::string_view::npos : dot - position);
    const auto value = str::parse_u64(part);
    if (!value.has_value() || *value > 255) {
      return false;
    }
    ++parts;
    if (dot == std::string_view::npos) {
      break;
    }
    position = dot + 1;
  }
  return parts == 4 && prefix <= 32;
}

struct Parser {
  std::string_view path;
  Config config;
  std::optional<Strategy> current_strategy;
  std::optional<BlobPool> current_pool;
  std::vector<std::string> strategy_names;
  bool section_lists{false};
  std::size_t line_number{0};

  [[nodiscard]] Result<void> fail_at(std::size_t column, std::string message) {
    return std::unexpected(make_error(ParseError{line_number, column, std::move(message)}));
  }

  [[nodiscard]] Result<void> flush_strategy() {
    if (!current_strategy.has_value()) {
      return {};
    }
    Strategy strategy = std::move(*current_strategy);
    current_strategy.reset();
    if (strategy.steps.empty()) {
      return fail_at(1, "strategy '" + strategy.name + "' needs a do pipeline");
    }
    for (const std::string& list : strategy.lists) {
      bool found = false;
      for (const ListDef& definition : config.lists) {
        if (definition.name == list) {
          found = true;
          break;
        }
      }
      if (!found) {
        return fail_at(1,
                       "strategy '" + strategy.name + "' references unknown list '" + list + "'");
      }
    }
    for (const std::string& name : strategy_names) {
      if (name == strategy.name) {
        return fail_at(1, "duplicate strategy '" + strategy.name + "'");
      }
    }
    strategy_names.push_back(strategy.name);
    config.strategies.push_back(std::move(strategy));
    return {};
  }

  [[nodiscard]] Result<void> apply_list(const std::string& key, std::size_t column,
                                        std::string_view value_text) {
    for (const ListDef& definition : config.lists) {
      if (definition.name == key) {
        return fail_at(column, "duplicate list '" + key + "'");
      }
    }
    ListDef definition;
    definition.name = key;
    if (value_text.empty()) {
      return fail_at(column, "list '" + key + "' has no value");
    }
    if (value_text.front() == '{') {
      std::size_t used = 0;
      const auto file = parse_inline_file(value_text, used);
      if (!file.has_value()) {
        return fail_at(column, "list '" + key + "': expected { file = \"path\" }");
      }
      if (!trim(value_text.substr(used)).empty()) {
        return fail_at(column + used, "trailing characters after the list table");
      }
      definition.file = *file;
      auto loaded = load_list_file(*file, definition);
      if (!loaded) {
        return loaded;
      }
    } else {
      std::size_t used = 0;
      const auto items = parse_array(value_text, used);
      if (!items.has_value()) {
        return fail_at(column, "list '" + key + "': expected an array of strings");
      }
      if (!trim(value_text.substr(used)).empty()) {
        return fail_at(column + used, "trailing characters after the array");
      }
      for (const std::string& item : *items) {
        auto added = add_list_entry(definition, item, column);
        if (!added) {
          return added;
        }
      }
    }
    if (definition.domains.empty() && definition.nets.empty()) {
      return fail_at(column, "list '" + key + "' is empty");
    }
    config.lists.push_back(std::move(definition));
    return {};
  }

  [[nodiscard]] Result<void> add_list_entry(ListDef& definition, std::string_view item,
                                            std::size_t column) {
    const std::string value(trim(item));
    if (value.empty()) {
      return fail_at(column, "empty list entry");
    }
    if (looks_like_net(value)) {
      if (!valid_net(value)) {
        return fail_at(column, "invalid IP/CIDR entry '" + value + "'");
      }
      definition.nets.push_back(value);
      return {};
    }
    std::string domain = lower(value);
    // '*' is allowed for wildcard entries; any other odd character is not.
    for (const char symbol : domain) {
      const bool valid = (symbol >= 'a' && symbol <= 'z') || (symbol >= '0' && symbol <= '9') ||
                         symbol == '.' || symbol == '-' || symbol == '_' || symbol == '*' ||
                         symbol == '?';
      if (!valid) {
        return fail_at(column, "invalid domain entry '" + value + "'");
      }
    }
    definition.domains.push_back(std::move(domain));
    return {};
  }

  [[nodiscard]] Result<void> load_list_file(const std::string& file, ListDef& definition) {
    std::string resolved = file;
    if (resolved.empty()) {
      return fail_at(1, "empty list file path");
    }
    if (!is_absolute_path(resolved)) {
      resolved = directory_of(path) + resolved;
    }
    std::ifstream input(resolved, std::ios::binary);
    if (!input.is_open()) {
      return fail_at(1, "cannot open list file '" + resolved + "'");
    }
    input.seekg(0, std::ios::end);
    const std::streamoff size = input.tellg();
    if (size < 0 || static_cast<std::uint64_t>(size) > k_max_list_bytes) {
      return fail_at(1, "list file '" + resolved + "' is too large");
    }
    input.seekg(0, std::ios::beg);
    std::string line;
    std::size_t count = 0;
    while (std::getline(input, line)) {
      if (++count > k_max_list_lines) {
        return fail_at(1, "list file '" + resolved + "' has too many lines");
      }
      if (line.size() > k_max_list_line) {
        return fail_at(1, "list file '" + resolved + "': line is too long");
      }
      const std::size_t hash = line.find('#');
      if (hash != std::string::npos) {
        line.resize(hash);
      }
      const std::string_view value = trim(line);
      if (value.empty()) {
        continue;
      }
      auto added = add_list_entry(definition, value, 1);
      if (!added) {
        return fail_at(1, "list file '" + resolved + "': " + added.error().message);
      }
    }
    if (definition.domains.empty() && definition.nets.empty()) {
      return fail_at(1, "list file '" + resolved + "' has no entries");
    }
    return {};
  }

  [[nodiscard]] Result<void> apply_pool(std::string_view key, std::size_t column,
                                        std::string_view value) {
    if (!current_pool.has_value()) {
      return fail_at(column, "blob_pool key outside a [blob_pool.<name>] section");
    }
    BlobPool& pool = *current_pool;
    if (key == "blobs") {
      std::size_t used = 0;
      const auto items = parse_array(value, used);
      if (!items.has_value() || !trim(value.substr(used)).empty()) {
        return fail_at(column, "blob_pool.blobs must be an array of quoted paths");
      }
      if (items->empty() || items->size() > 32) {
        return fail_at(column, "blob_pool.blobs must contain 1..32 paths");
      }
      for (const std::string& item : *items) {
        const std::string path(trim(item));
        if (path.empty()) {
          return fail_at(column, "blob_pool.blobs contains an empty path");
        }
        if (std::find(pool.blob_paths.begin(), pool.blob_paths.end(), path) !=
            pool.blob_paths.end()) {
          return fail_at(column, "blob_pool.blobs contains duplicate '" + path + "'");
        }
        pool.blob_paths.push_back(path);
      }
      return {};
    }
    if (key == "blobs_hex") {
      std::size_t used = 0;
      const auto items = parse_array(value, used);
      if (!items.has_value() || !trim(value.substr(used)).empty()) {
        return fail_at(column, "blob_pool.blobs_hex must be an array of hex strings");
      }
      if (items->empty() || items->size() > 32) {
        return fail_at(column, "blob_pool.blobs_hex must contain 1..32 blobs");
      }
      if (!pool.blob_paths.empty()) {
        return fail_at(column, "blob_pool: use either blobs or blobs_hex, not both");
      }
      for (const std::string& item : *items) {
        const auto bytes = str::parse_hex(trim(item));
        if (!bytes.has_value() || bytes->empty() || bytes->size() > 65535) {
          return fail_at(column, "blob_pool.blobs_hex contains an invalid hex blob");
        }
        pool.blobs.push_back(*bytes);
      }
      pool.inline_blobs = true;
      return {};
    }
    if (key == "mutate") {
      std::size_t used = 0;
      const auto unquoted = parse_string(value, used);
      if (!unquoted.has_value() || !trim(value.substr(used)).empty()) {
        return fail_at(column, "blob_pool.mutate must be a quoted string like \"8:12, 20:8\"");
      }
      const auto ranges = parse_mutate_ranges(*unquoted);
      if (!ranges.has_value()) {
        return fail_at(column, "blob_pool.mutate: expected offset:length, ...");
      }
      pool.mutate = *ranges;
      return {};
    }
    if (key == "weights" || key == "repeats" || key == "udplen" || key == "ttl") {
      std::size_t used = 0;
      const auto items = parse_array(value, used);
      if (!items.has_value() || !trim(value.substr(used)).empty()) {
        return fail_at(column, "blob_pool." + std::string(key) + " must be an array of integers");
      }
      std::vector<std::uint64_t> numbers;
      numbers.reserve(items->size());
      for (const std::string& item : *items) {
        const auto number = str::parse_u64(trim(item));
        if (!number.has_value()) {
          return fail_at(column, "blob_pool." + std::string(key) + " must contain integers");
        }
        numbers.push_back(*number);
      }
      if (key == "weights") {
        if (numbers.empty()) {
          return fail_at(column, "blob_pool.weights must not be empty");
        }
        for (const std::uint64_t weight : numbers) {
          if (weight > 1000) {
            return fail_at(column, "blob_pool.weights entries must be 0..1000");
          }
          pool.weights.push_back(static_cast<std::uint32_t>(weight));
        }
        return {};
      }
      if (numbers.size() != 2) {
        return fail_at(column, "blob_pool." + std::string(key) + " must be [min, max]");
      }
      const std::uint64_t low = numbers[0];
      const std::uint64_t high = numbers[1];
      if (low > high) {
        return fail_at(column, "blob_pool." + std::string(key) + ": min must be <= max");
      }
      if (key == "repeats") {
        if (low < 1 || high > 16) {
          return fail_at(column, "blob_pool.repeats must be 1..16");
        }
        pool.repeats_min = static_cast<std::uint8_t>(low);
        pool.repeats_max = static_cast<std::uint8_t>(high);
      } else if (key == "udplen") {
        if (low < 64 || high > 1400) {
          return fail_at(column, "blob_pool.udplen must be 64..1400");
        }
        pool.udp_len_min = static_cast<std::uint16_t>(low);
        pool.udp_len_max = static_cast<std::uint16_t>(high);
      } else {
        if (low < 1 || high > 32) {
          return fail_at(column, "blob_pool.ttl must be 1..32");
        }
        pool.ttl_min = static_cast<std::uint8_t>(low);
        pool.ttl_max = static_cast<std::uint8_t>(high);
      }
      return {};
    }
    return fail_at(column, "unknown blob_pool key '" + std::string(key) + "'");
  }

  [[nodiscard]] Result<void> flush_pool() {
    if (!current_pool.has_value()) {
      return {};
    }
    BlobPool pool = std::move(*current_pool);
    current_pool.reset();
    if (pool.name.empty()) {
      return fail_at(1, "blob_pool name is empty");
    }
    if (pool.blob_paths.empty() && pool.blobs.empty()) {
      return fail_at(1, "blob_pool '" + pool.name + "' has no blobs");
    }
    if (pool.inline_blobs && !pool.blob_paths.empty()) {
      return fail_at(1, "blob_pool '" + pool.name + "': use either blobs or blobs_hex");
    }
    const std::size_t blob_count = pool.inline_blobs ? pool.blobs.size() : pool.blob_paths.size();
    if (!pool.weights.empty() && pool.weights.size() != blob_count) {
      return fail_at(1, "blob_pool '" + pool.name + "': weights must match blobs length");
    }
    if (!pool.weights.empty()) {
      std::uint64_t total = 0;
      for (const std::uint32_t weight : pool.weights) {
        total += weight;
      }
      if (total == 0) {
        return fail_at(1, "blob_pool '" + pool.name + "': weights must have a positive total");
      }
    }
    for (const BlobPool& earlier : config.blob_pools) {
      if (earlier.name == pool.name) {
        return fail_at(1, "duplicate blob_pool '" + pool.name + "'");
      }
    }
    config.blob_pools.push_back(std::move(pool));
    return {};
  }

  [[nodiscard]] Result<void> apply_top(std::string_view key, std::size_t column,
                                       std::string_view value) {
    if (key == "schema_version") {
      const auto number = str::parse_u64(value);
      if (!number.has_value()) {
        return fail_at(column, "schema_version must be an integer");
      }
      if (*number != k_schema_version) {
        return fail_at(column, "unsupported schema_version " + std::to_string(*number) +
                                   " (expected " + std::to_string(k_schema_version) +
                                   "; v1 configs must be migrated, see ADR-5)");
      }
      return {};
    }
    if (key == "table" || key == "log_level" || key == "log_format") {
      std::size_t used = 0;
      const auto unquoted = parse_string(value, used);
      if (!unquoted.has_value() || !trim(value.substr(used)).empty()) {
        return fail_at(column, std::string(key) + " must be a quoted string");
      }
      if (key == "table") {
        config.table = *unquoted;
      } else if (key == "log_level") {
        const auto level = log::parse_level(*unquoted);
        if (!level.has_value()) {
          return fail_at(column, "log_level must be err|warn|info|debug|trace");
        }
        config.log_level = *level;
      } else {
        const auto format = log::parse_format(*unquoted);
        if (!format.has_value()) {
          return fail_at(column, "log_format must be pretty|plain|json");
        }
        config.log_format = *format;
      }
      return {};
    }
    if (key == "queue_out" || key == "queue_in") {
      const auto number = str::parse_u64(value);
      if (!number.has_value() || *number > 65535) {
        return fail_at(column, "queue number must be 0..65535");
      }
      if (key == "queue_out") {
        config.queues.out = static_cast<std::uint16_t>(*number);
      } else {
        config.queues.in = static_cast<std::uint16_t>(*number);
      }
      return {};
    }
    if (key == "fail_open") {
      if (value == "true") {
        config.fail_open = true;
      } else if (value == "false") {
        config.fail_open = false;
      } else {
        return fail_at(column, "fail_open must be true or false");
      }
      return {};
    }
    if (key == "fake_ttl") {
      const auto number = str::parse_u64(value);
      if (!number.has_value() || *number < 1 || *number > 32) {
        return fail_at(column, "fake_ttl must be 1..32");
      }
      config.fake_ttl = static_cast<std::uint8_t>(*number);
      return {};
    }
    if (key == "voice_guard") {
      if (value == "true") {
        config.voice_guard.enabled = true;
      } else if (value == "false") {
        config.voice_guard.enabled = false;
      } else {
        return fail_at(column, "voice_guard must be true or false");
      }
      return {};
    }
    if (key == "voice_guard_silence_ms" || key == "voice_guard_cooldown_ms" ||
        key == "voice_guard_min_packets" || key == "voice_guard_max_rearms") {
      const auto number = str::parse_u64(value);
      if (!number.has_value()) {
        return fail_at(column, std::string(key) + " must be an integer");
      }
      if (key == "voice_guard_silence_ms") {
        if (*number < 100 || *number > 60'000) {
          return fail_at(column, "voice_guard_silence_ms must be 100..60000");
        }
        config.voice_guard.silence_ms = *number;
      } else if (key == "voice_guard_cooldown_ms") {
        if (*number > 60'000) {
          return fail_at(column, "voice_guard_cooldown_ms must be 0..60000");
        }
        config.voice_guard.cooldown_ms = *number;
      } else if (key == "voice_guard_min_packets") {
        if (*number < 1 || *number > 1000) {
          return fail_at(column, "voice_guard_min_packets must be 1..1000");
        }
        config.voice_guard.min_packets = static_cast<std::uint32_t>(*number);
      } else {
        if (*number > 20) {
          return fail_at(column, "voice_guard_max_rearms must be 0..20");
        }
        config.voice_guard.max_rearms = static_cast<std::uint8_t>(*number);
      }
      return {};
    }
    return fail_at(column, "unknown key '" + std::string(key) + "'");
  }

  [[nodiscard]] Result<void> apply_strategy(std::string_view key, std::size_t column,
                                            std::string_view value) {
    if (!current_strategy.has_value()) {
      return fail_at(column, "strategy key outside a [strategy.<name>] section");
    }
    Strategy& strategy = *current_strategy;
    if (key == "lists" || key == "hosts") {
      std::size_t used = 0;
      const auto items = parse_array(value, used);
      if (!items.has_value()) {
        return fail_at(column, std::string(key) + " must be an array of strings");
      }
      if (!trim(value.substr(used)).empty()) {
        return fail_at(column + used, "trailing characters after the array");
      }
      auto& target = key == "lists" ? strategy.lists : strategy.hosts;
      for (const std::string& item : *items) {
        const std::string trimmed = std::string(trim(item));
        if (trimmed.empty()) {
          return fail_at(column, "empty entry");
        }
        target.push_back(trimmed);
      }
      return {};
    }
    if (key == "dports") {
      std::size_t used = 0;
      const auto items = parse_array(value, used);
      if (!items.has_value()) {
        return fail_at(column, "dports must be an array of integers");
      }
      for (const std::string& item : *items) {
        const std::size_t dash = item.find('-');
        if (dash != std::string::npos) {
          const auto first = str::parse_u64(trim(item.substr(0, dash)));
          const auto last = str::parse_u64(trim(item.substr(dash + 1)));
          if (!first.has_value() || !last.has_value() || *first == 0 || *last > 65535 ||
              *first > *last) {
            return fail_at(column, "dport range must be 'lo-hi' with 1 <= lo <= hi <= 65535");
          }
          DportRange range;
          range.first = static_cast<std::uint16_t>(*first);
          range.last = static_cast<std::uint16_t>(*last);
          strategy.dport_ranges.push_back(range);
          continue;
        }
        const auto port = str::parse_u64(item);
        if (!port.has_value() || *port == 0 || *port > 65535) {
          return fail_at(column, "dports must contain 1..65535");
        }
        strategy.dports.push_back(static_cast<std::uint16_t>(*port));
      }
      return {};
    }
    if (key == "dpi") {
      std::size_t used = 0;
      const auto unquoted = parse_string(value, used);
      if (!unquoted.has_value() || !trim(value.substr(used)).empty()) {
        return fail_at(column, "dpi must be a quoted string");
      }
      strategy.dpi = *unquoted;
      return {};
    }
    if (key == "l7") {
      std::size_t used = 0;
      const auto unquoted = parse_string(value, used);
      if (!unquoted.has_value() || !trim(value.substr(used)).empty()) {
        return fail_at(column, "l7 must be a quoted string");
      }
      const auto parsed = parse_l7(*unquoted);
      if (!parsed.has_value()) {
        return fail_at(column, "l7 must be any|tls|http (quic lands with phase 7)");
      }
      strategy.l7 = *parsed;
      return {};
    }
    if (key == "do") {
      std::size_t used = 0;
      const auto pipeline = parse_string(value, used);
      if (!pipeline.has_value()) {
        return fail_at(column, "do must be a quoted pipeline string");
      }
      if (!trim(value.substr(used)).empty()) {
        return fail_at(column + used, "trailing characters after the do string");
      }
      DoError dsl_error;
      const auto steps = parse_do(*pipeline, dsl_error);
      if (!steps) {
        return fail_at(column + dsl_error.offset, "do: " + dsl_error.message + " (col " +
                                                      std::to_string(column + dsl_error.offset) +
                                                      ")");
      }
      strategy.steps = *steps;
      return {};
    }
    return fail_at(column, "unknown strategy key '" + std::string(key) + "'");
  }

  [[nodiscard]] Result<void> run(std::string_view text) {
    std::size_t position = 0;
    while (position <= text.size()) {
      const std::size_t newline = text.find('\n', position);
      const std::string_view raw =
          text.substr(position, newline == std::string_view::npos ? std::string_view::npos
                                                                  : newline - position);
      position = newline == std::string_view::npos ? text.size() + 1 : newline + 1;
      ++line_number;
      if (is_comment_or_empty(raw)) {
        continue;
      }
      const std::string_view line = trim(raw);
      const std::size_t indent = static_cast<std::size_t>(raw.find(line));
      if (line.front() == '[') {
        if (line.size() < 3 || line.back() != ']') {
          return fail_at(indent + 1, "malformed table header");
        }
        const std::string_view header = trim(line.substr(1, line.size() - 2));
        auto flushed = flush_strategy();
        if (!flushed) {
          return flushed;
        }
        auto flushed_pool = flush_pool();
        if (!flushed_pool) {
          return flushed_pool;
        }
        section_lists = false;
        if (header == "lists") {
          section_lists = true;
          continue;
        }
        constexpr std::string_view pool_prefix = "blob_pool.";
        if (header.rfind(pool_prefix, 0) == 0) {
          std::string name(trim(header.substr(pool_prefix.size())));
          if (name.empty()) {
            return fail_at(indent + 1, "blob_pool name is empty");
          }
          if (name.size() >= 2 && (name.front() == '"' || name.front() == '\'')) {
            std::size_t used = 0;
            const auto unquoted = parse_string(name, used);
            if (!unquoted.has_value()) {
              return fail_at(indent + 1, "malformed blob_pool name");
            }
            name = *unquoted;
          }
          current_pool = BlobPool{};
          current_pool->name = name;
          continue;
        }
        constexpr std::string_view prefix = "strategy.";
        if (header.rfind(prefix, 0) == 0) {
          std::string name(trim(header.substr(prefix.size())));
          if (name.empty()) {
            return fail_at(indent + 1, "strategy name is empty");
          }
          if (name.size() >= 2 && (name.front() == '"' || name.front() == '\'')) {
            std::size_t used = 0;
            const auto unquoted = parse_string(name, used);
            if (!unquoted.has_value()) {
              return fail_at(indent + 1, "malformed strategy name");
            }
            name = *unquoted;
          }
          current_strategy = Strategy{};
          current_strategy->name = name;
          continue;
        }
        return fail_at(indent + 1, "unknown table '" + std::string(header) + "'");
      }

      const std::size_t equals = line.find('=');
      if (equals == std::string_view::npos) {
        return fail_at(indent + 1, "expected 'key = value'");
      }
      const std::string_view key = trim(line.substr(0, equals));
      if (key.empty()) {
        return fail_at(indent + 1, "empty key");
      }
      const std::size_t value_offset = indent + equals + 1;
      const std::string_view value = trim(line.substr(equals + 1));
      if (value.empty()) {
        return fail_at(value_offset + 1, "missing value");
      }
      Result<void> applied;
      if (section_lists) {
        applied = apply_list(std::string(key), value_offset + 1, value);
      } else if (current_pool.has_value()) {
        applied = apply_pool(key, value_offset + 1, value);
      } else if (current_strategy.has_value()) {
        applied = apply_strategy(key, value_offset + 1, value);
      } else {
        applied = apply_top(key, value_offset + 1, value);
      }
      if (!applied) {
        return applied;
      }
    }
    auto flushed = flush_strategy();
    if (!flushed) {
      return flushed;
    }
    auto flushed_pool = flush_pool();
    if (!flushed_pool) {
      return flushed_pool;
    }
    if (config.strategies.empty()) {
      return std::unexpected(
          make_error(ParseError{line_number, 1, "config defines no [strategy.*]"}));
    }
    return {};
  }
};

}  // namespace

Result<Config> parse_config(std::string_view text, std::string_view path) {
  Parser parser;
  parser.path = path;
  parser.config.schema_version = k_schema_version;
  const auto ran = parser.run(text);
  if (!ran) {
    return std::unexpected(ran.error());
  }
  // Load udp-fake blobs now: the packet path must not touch the filesystem.
  const std::string base_dir = directory_of(path);
  for (Config& config = parser.config; auto& strategy : config.strategies) {
    for (cfg::Step& step : strategy.steps) {
      if (step.blob.empty()) {
        continue;
      }
      std::string resolved = step.blob;
      if (!is_absolute_path(resolved)) {
        resolved = base_dir + resolved;
      }
      std::ifstream input(resolved, std::ios::binary);
      if (!input.is_open()) {
        return fail(Err::config, "cannot open udp-fake blob '" + resolved + "'");
      }
      input.seekg(0, std::ios::end);
      const std::streamoff size = input.tellg();
      input.seekg(0, std::ios::beg);
      if (size <= 0 || size > 65535) {
        return fail(Err::config, "invalid udp-fake blob size in '" + resolved + "'");
      }
      step.blob_data.resize(static_cast<std::size_t>(size));
      input.read(reinterpret_cast<char*>(step.blob_data.data()), size);
      if (!input) {
        return fail(Err::config, "cannot read udp-fake blob '" + resolved + "'");
      }
    }
  }
  // Load udp-morph pool blobs at config time for the same hot-path reason.
  for (BlobPool& pool : parser.config.blob_pools) {
    if (pool.inline_blobs) {
      continue;
    }
    for (const std::string& blob_path : pool.blob_paths) {
      std::string resolved = blob_path;
      if (!is_absolute_path(resolved)) {
        resolved = base_dir + resolved;
      }
      std::ifstream input(resolved, std::ios::binary);
      if (!input.is_open()) {
        return fail(Err::config,
                    "cannot open blob_pool '" + pool.name + "' blob '" + resolved + "'");
      }
      input.seekg(0, std::ios::end);
      const std::streamoff size = input.tellg();
      input.seekg(0, std::ios::beg);
      if (size <= 0 || size > 65535) {
        return fail(Err::config,
                    "invalid blob_pool '" + pool.name + "' blob size in '" + resolved + "'");
      }
      std::vector<std::uint8_t> data(static_cast<std::size_t>(size));
      input.read(reinterpret_cast<char*>(data.data()), size);
      if (!input) {
        return fail(Err::config,
                    "cannot read blob_pool '" + pool.name + "' blob '" + resolved + "'");
      }
      pool.blobs.push_back(std::move(data));
    }
  }
  return parser.config;
}

Result<Config> load_config_file(const std::string& path) {
  std::ifstream input(path, std::ios::binary);
  if (!input.is_open()) {
    return fail(Err::io, "cannot open config '" + path + "': " + std::strerror(errno));
  }
  input.seekg(0, std::ios::end);
  const std::streamoff size = input.tellg();
  if (size < 0 || static_cast<std::uint64_t>(size) > k_max_config_bytes) {
    return fail(Err::config, "config '" + path + "' is too large");
  }
  input.seekg(0, std::ios::beg);
  const std::string text((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
  return parse_config(text, path);
}

}  // namespace kestrel::cfg
