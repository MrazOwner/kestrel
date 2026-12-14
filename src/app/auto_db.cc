#include "app/auto_db.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <utility>

namespace kestrel::app::autotool {

std::string normalize_target(std::string target) {
  if (target.rfind("strategy.", 0) == 0) {
    target.erase(0, std::strlen("strategy."));
  }
  return target;
}

std::optional<Database> load_database(const std::string& path, const std::string& target,
                                      std::string& error) {
  std::FILE* file = std::fopen(path.c_str(), "rb");
  if (file == nullptr) {
    error = "cannot open database " + path;
    return std::nullopt;
  }
  std::string text;
  char buffer[4096];
  for (;;) {
    const std::size_t count = std::fread(buffer, 1, sizeof(buffer), file);
    if (count == 0) {
      break;
    }
    text.append(buffer, count);
  }
  std::fclose(file);
  JsonReader reader(text);
  auto root = reader.parse();
  if (!root) {
    error = "invalid JSON in " + path + ": " + reader.error();
    return std::nullopt;
  }
  Database database;
  if (const Json* value = root->at("target");
      value != nullptr && value->type == Json::Type::string) {
    database.target = normalize_target(value->string);
    if (!database.target.empty() && database.target != target) {
      error = "database target '" + database.target + "' does not match '" + target + "'";
      return std::nullopt;
    }
  }
  if (const Json* value = root->at("test_type");
      value != nullptr && value->type == Json::Type::string) {
    database.test_type = value->string;
  }
  if (database.test_type != "tls_handshake") {
    error = "auto currently supports test_type=tls_handshake, got '" + database.test_type + "'";
    return std::nullopt;
  }
  if (const Json* hosts = root->at("test_hosts");
      hosts != nullptr && hosts->type == Json::Type::array) {
    for (const Json& item : hosts->array) {
      if (item.type == Json::Type::string && !item.string.empty()) {
        database.test_hosts.push_back(item.string);
      }
    }
  }
  if (database.test_hosts.empty()) {
    error = "database has no test_hosts";
    return std::nullopt;
  }
  if (const Json* value = root->at("attempts");
      value != nullptr && value->type == Json::Type::number) {
    database.attempts = static_cast<int>(value->number);
  }
  if (const Json* value = root->at("timeout_ms");
      value != nullptr && value->type == Json::Type::number) {
    database.timeout_ms = static_cast<int>(value->number);
  }
  if (const Json* candidates = root->at("candidates");
      candidates != nullptr && candidates->type == Json::Type::array) {
    for (const Json& item : candidates->array) {
      if (item.type != Json::Type::object) {
        continue;
      }
      Candidate candidate;
      if (const Json* id = item.at("id"); id != nullptr && id->type == Json::Type::string) {
        candidate.id = id->string;
      }
      if (const Json* do_value = item.at("do");
          do_value != nullptr && do_value->type == Json::Type::string) {
        candidate.do_value = do_value->string;
      }
      if (const Json* priority = item.at("priority");
          priority != nullptr && priority->type == Json::Type::number) {
        candidate.priority = priority->number;
      }
      if (!candidate.id.empty() && !candidate.do_value.empty()) {
        database.candidates.push_back(std::move(candidate));
      }
    }
  }
  if (database.candidates.empty()) {
    error = "database has no valid candidates";
    return std::nullopt;
  }
  std::stable_sort(
      database.candidates.begin(), database.candidates.end(),
      [](const Candidate& left, const Candidate& right) { return left.priority > right.priority; });
  return database;
}

std::string find_default_db(const std::string& config, const std::string& target) {
  const std::filesystem::path config_path = std::filesystem::absolute(config);
  const std::vector<std::filesystem::path> candidates = {
      config_path.parent_path() / ".." / "strategy" / (target + ".json"),
      config_path.parent_path() / "strategy" / (target + ".json"),
      std::filesystem::current_path() / "examples" / "strategy" / (target + ".json"),
  };
  for (const auto& candidate : candidates) {
    std::error_code ec;
    if (std::filesystem::is_regular_file(candidate, ec)) {
      return std::filesystem::weakly_canonical(candidate, ec).string();
    }
  }
  return {};
}

}  // namespace kestrel::app::autotool
