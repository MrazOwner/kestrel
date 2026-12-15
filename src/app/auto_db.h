#pragma once

#include <optional>
#include <string>
#include <vector>

#include "app/auto_json.h"

namespace kestrel::app::autotool {

struct Candidate {
  std::string id;
  std::string do_value;
  double priority{0.0};
};

struct Database {
  std::string target;
  std::string test_type{"tls_handshake"};
  std::string probe_kind{"stun"};
  std::vector<std::string> test_hosts;
  int attempts{3};
  int timeout_ms{4000};
  std::vector<Candidate> candidates;
};

std::string normalize_target(std::string target);
std::optional<Database> load_database(const std::string& path, const std::string& target,
                                      std::string& error);
std::string find_default_db(const std::string& config, const std::string& target);
std::string provider_overlay_path(const std::string& db_path, const std::string& provider,
                                  const std::string& target);
bool apply_overlay(Database& database, const std::string& path, const std::string& target,
                   std::string& error);

}  // namespace kestrel::app::autotool
