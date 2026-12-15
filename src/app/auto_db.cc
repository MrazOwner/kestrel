#include "app/auto_db.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <map>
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
  if (database.test_type != "tls_handshake" && database.test_type != "udp_rtc") {
    error = "auto supports test_type=tls_handshake or udp_rtc, got '" + database.test_type + "'";
    return std::nullopt;
  }
  if (const Json* value = root->at("probe_kind");
      value != nullptr && value->type == Json::Type::string) {
    database.probe_kind = value->string;
  }
  if (database.test_type == "udp_rtc" && database.probe_kind != "stun" &&
      database.probe_kind != "discovery" && database.probe_kind != "discord") {
    error = "udp_rtc probe_kind must be stun or discovery";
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
  if (database.test_type == "tls_handshake" && database.test_hosts.empty()) {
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
      if (const Json* enabled = item.at("enabled");
          enabled != nullptr && enabled->type == Json::Type::boolean && !enabled->boolean) {
        continue;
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
  std::vector<std::string> names = {target};
  if (target.size() > 4 && target.compare(target.size() - 4, 4, "_tls") == 0) {
    names.push_back(target.substr(0, target.size() - 4));
  }
  for (const std::string& name : names) {
    const std::vector<std::filesystem::path> candidates = {
        config_path.parent_path() / ".." / "strategy" / (name + ".json"),
        config_path.parent_path() / "strategy" / (name + ".json"),
        std::filesystem::current_path() / "examples" / "strategy" / (name + ".json"),
    };
    for (const auto& candidate : candidates) {
      std::error_code ec;
      if (std::filesystem::is_regular_file(candidate, ec)) {
        return std::filesystem::weakly_canonical(candidate, ec).string();
      }
    }
  }
  return {};
}

std::string provider_overlay_path(const std::string& db_path, const std::string& provider,
                                  const std::string& target) {
  std::error_code ec;
  const std::filesystem::path base = std::filesystem::path(db_path).parent_path();
  std::vector<std::string> names = {target, std::filesystem::path(db_path).stem().string()};
  if (target.size() > 4 && target.compare(target.size() - 4, 4, "_tls") == 0) {
    names.push_back(target.substr(0, target.size() - 4));
  }
  for (const std::string& name : names) {
    const std::filesystem::path path = base / "providers" / provider / (name + ".json");
    if (std::filesystem::is_regular_file(path, ec)) {
      return std::filesystem::weakly_canonical(path, ec).string();
    }
  }
  return {};
}

bool apply_overlay(Database& database, const std::string& path, const std::string& target,
                   std::string& error) {
  std::FILE* file = std::fopen(path.c_str(), "rb");
  if (file == nullptr) {
    error = "cannot open provider overlay " + path;
    return false;
  }
  std::string text;
  char buffer[4096];
  for (;;) {
    const std::size_t count = std::fread(buffer, 1, sizeof(buffer), file);
    if (count == 0) break;
    text.append(buffer, count);
  }
  std::fclose(file);

  JsonReader reader(text);
  auto root = reader.parse();
  if (!root) {
    error = "invalid JSON in " + path + ": " + reader.error();
    return false;
  }
  if (const Json* value = root->at("target");
      value != nullptr && value->type == Json::Type::string) {
    if (normalize_target(value->string) != target) {
      error = "overlay target does not match strategy." + target;
      return false;
    }
  }
  std::vector<std::string> disabled;
  if (const Json* list = root->at("disabled"); list != nullptr && list->type == Json::Type::array) {
    for (const Json& item : list->array) {
      if (item.type == Json::Type::string) disabled.push_back(item.string);
    }
  }
  std::map<std::string, double> priorities;
  if (const Json* priority = root->at("priority");
      priority != nullptr && priority->type == Json::Type::object) {
    for (const auto& [id, value] : priority->object) {
      if (value.type == Json::Type::number) priorities[id] = value.number;
    }
  }
  struct Override {
    Candidate candidate;
    bool enabled{true};
  };
  std::map<std::string, Override> overrides;
  if (const Json* candidates = root->at("candidates");
      candidates != nullptr && candidates->type == Json::Type::array) {
    for (const Json& item : candidates->array) {
      if (item.type != Json::Type::object) continue;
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
      if (candidate.id.empty()) continue;
      Override entry;
      entry.candidate = candidate;
      if (const Json* enabled = item.at("enabled");
          enabled != nullptr && enabled->type == Json::Type::boolean) {
        entry.enabled = enabled->boolean;
      }
      overrides[candidate.id] = entry;
    }
  }
  std::vector<Candidate> merged;
  for (const Candidate& candidate : database.candidates) {
    if (std::find(disabled.begin(), disabled.end(), candidate.id) != disabled.end()) {
      continue;
    }
    auto it = overrides.find(candidate.id);
    if (it != overrides.end()) {
      if (!it->second.enabled) continue;
      Candidate updated = candidate;
      if (!it->second.candidate.do_value.empty()) updated.do_value = it->second.candidate.do_value;
      if (it->second.candidate.priority != 0.0) updated.priority = it->second.candidate.priority;
      merged.push_back(std::move(updated));
      overrides.erase(it);
    } else {
      merged.push_back(candidate);
    }
  }
  for (const auto& [id, entry] : overrides) {
    if (entry.enabled && !entry.candidate.do_value.empty()) {
      merged.push_back(entry.candidate);
    }
  }
  for (Candidate& candidate : merged) {
    auto it = priorities.find(candidate.id);
    if (it != priorities.end()) candidate.priority = it->second;
  }
  std::stable_sort(merged.begin(), merged.end(), [](const Candidate& left, const Candidate& right) {
    return left.priority > right.priority;
  });
  database.candidates = std::move(merged);
  return true;
}

}  // namespace kestrel::app::autotool
