#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "l7/l7_tls.h"
#include "packets/pkt.h"

namespace {

struct Case {
  std::string name;
  std::string action;
  std::vector<std::uint8_t> packet;
  std::map<std::string, std::string> expectations;
};

std::optional<std::vector<std::uint8_t>> parse_hex(const std::string& text) {
  std::vector<std::uint8_t> bytes;
  std::size_t index = 0;
  while (index < text.size()) {
    while (index < text.size() && (text[index] == ' ' || text[index] == '\t')) {
      ++index;
    }
    if (index >= text.size()) {
      break;
    }
    if (index + 1 >= text.size()) {
      return std::nullopt;
    }
    const auto digit = [](char symbol) -> int {
      if (symbol >= '0' && symbol <= '9') {
        return symbol - '0';
      }
      if (symbol >= 'a' && symbol <= 'f') {
        return symbol - 'a' + 10;
      }
      if (symbol >= 'A' && symbol <= 'F') {
        return symbol - 'A' + 10;
      }
      return -1;
    };
    const int high = digit(text[index]);
    const int low = digit(text[index + 1]);
    if (high < 0 || low < 0) {
      return std::nullopt;
    }
    bytes.push_back(static_cast<std::uint8_t>((static_cast<unsigned>(high) << 4u) |
                                              static_cast<unsigned>(low)));
    index += 2;
  }
  return bytes;
}

std::optional<Case> load_case(const std::filesystem::path& path) {
  std::ifstream file(path);
  if (!file.is_open()) {
    return std::nullopt;
  }
  Case test_case;
  std::string line;
  while (std::getline(file, line)) {
    const std::size_t separator = line.find(':');
    if (separator == std::string::npos) {
      continue;
    }
    const std::string key = line.substr(0, separator);
    std::string value = line.substr(separator + 1);
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
      value.erase(value.begin());
    }
    if (key == "name") {
      test_case.name = value;
    } else if (key == "action") {
      test_case.action = value;
    } else if (key == "packet") {
      const auto bytes = parse_hex(value);
      if (!bytes) {
        std::fprintf(stderr, "%s: invalid hex packet\n", path.c_str());
        return std::nullopt;
      }
      test_case.packet = *bytes;
    } else if (key == "expect") {
      const std::size_t equals = value.find('=');
      if (equals == std::string::npos) {
        std::fprintf(stderr, "%s: invalid expectation '%s'\n", path.c_str(), value.c_str());
        return std::nullopt;
      }
      test_case.expectations[value.substr(0, equals)] = value.substr(equals + 1);
    }
  }
  if (test_case.name.empty() || test_case.packet.empty()) {
    return std::nullopt;
  }
  return test_case;
}

std::string proto_name(kestrel::pkt::L4Proto proto) {
  if (proto == kestrel::pkt::L4Proto::tcp) {
    return "tcp";
  }
  if (proto == kestrel::pkt::L4Proto::udp) {
    return "udp";
  }
  return "other";
}

bool check_tls_case(const Case& test_case) {
  const auto parsed = kestrel::pkt::parse(test_case.packet);
  if (!parsed) {
    std::printf("  %s: packet does not parse\n", test_case.name.c_str());
    return false;
  }
  if (parsed->l4 != kestrel::pkt::L4Proto::tcp) {
    std::printf("  %s: expected TCP\n", test_case.name.c_str());
    return false;
  }
  const auto hello = kestrel::l7::parse_client_hello(parsed->payload());
  bool ok = true;
  for (const auto& [key, expected] : test_case.expectations) {
    std::string actual;
    if (key == "sni") {
      actual = hello.sni;
    } else if (key == "tls_status") {
      actual =
          hello.status == kestrel::l7::HelloStatus::ok
              ? "ok"
              : (hello.status == kestrel::l7::HelloStatus::need_more ? "need_more" : "malformed");
    } else {
      std::printf("  %s: unknown expectation '%s'\n", test_case.name.c_str(), key.c_str());
      ok = false;
      continue;
    }
    if (actual != expected) {
      std::printf("  %s: %s expected '%s', got '%s'\n", test_case.name.c_str(), key.c_str(),
                  expected.c_str(), actual.c_str());
      ok = false;
    }
  }
  return ok;
}

bool check_case(const Case& test_case) {
  if (test_case.action == "tls") {
    return check_tls_case(test_case);
  }
  const auto parsed = kestrel::pkt::parse(test_case.packet);
  const auto error_expected = test_case.expectations.find("expect_error");
  if (error_expected != test_case.expectations.end()) {
    if (parsed) {
      std::printf("  %s: expected a parse error, got success\n", test_case.name.c_str());
      return false;
    }
    return true;
  }
  if (!parsed) {
    std::printf("  %s: unexpected parse error: %s\n", test_case.name.c_str(),
                parsed.error().message.c_str());
    return false;
  }

  bool ok = true;
  for (const auto& [key, expected] : test_case.expectations) {
    std::string actual;
    if (key == "version") {
      actual = parsed->version == kestrel::pkt::IpVersion::v4 ? "v4" : "v6";
    } else if (key == "proto") {
      actual = proto_name(parsed->l4);
    } else if (key == "ttl") {
      actual = std::to_string(parsed->ttl);
    } else if (key == "payload_len") {
      actual = std::to_string(parsed->payload_len);
    } else if (key == "fragmented") {
      actual = parsed->fragmented ? "1" : "0";
    } else {
      std::printf("  %s: unknown expectation '%s'\n", test_case.name.c_str(), key.c_str());
      ok = false;
      continue;
    }
    if (actual != expected) {
      std::printf("  %s: %s expected '%s', got '%s'\n", test_case.name.c_str(), key.c_str(),
                  expected.c_str(), actual.c_str());
      ok = false;
    }
  }
  return ok;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::fprintf(stderr, "usage: golden_runner <cases-dir>\n");
    return 2;
  }
  const std::filesystem::path cases_dir = argv[1];
  if (!std::filesystem::is_directory(cases_dir)) {
    std::fprintf(stderr, "golden: cases directory not found: %s\n", cases_dir.c_str());
    return 2;
  }

  std::vector<std::filesystem::path> files;
  for (const auto& entry : std::filesystem::directory_iterator(cases_dir)) {
    if (entry.is_regular_file() && entry.path().extension() == ".txt") {
      files.push_back(entry.path());
    }
  }
  std::sort(files.begin(), files.end());

  int failures = 0;
  int executed = 0;
  for (const auto& path : files) {
    const auto test_case = load_case(path);
    if (!test_case) {
      std::printf("[FAIL] %s: cannot load\n", path.filename().c_str());
      ++failures;
      continue;
    }
    ++executed;
    if (check_case(*test_case)) {
      std::printf("[ ok ] %s\n", test_case->name.c_str());
    } else {
      std::printf("[FAIL] %s\n", test_case->name.c_str());
      ++failures;
    }
  }
  std::printf("\ngolden: %d cases, %d failures\n", executed, failures);
  return failures == 0 ? 0 : 1;
}
