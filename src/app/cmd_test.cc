#include "app/commands.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "app/cli_dispatch.h"
#include "app/ctl.h"
#include "configs/cfg_compile.h"
#include "configs/cfg_toml.h"
#include "util/rand.h"
#include "util/result.h"
#include "util/str.h"

namespace kestrel::app {

namespace {

constexpr int k_default_timeout_ms = 4000;

struct TestOptions {
  std::vector<std::string> hosts;
  std::vector<std::string> endpoints;
  std::string list_path;
  std::string config_path;
  std::string probe_kind{"stun"};
  bool udp{false};
  bool baseline{false};
  bool json{false};
  int timeout_ms{k_default_timeout_ms};
  int probes{1};
};

struct HostResult {
  std::string host;
  std::string address;
  std::string dns{"error"};
  std::string result{"error"};
  std::string detail;
  long dns_ms{-1};
  long tcp_ms{-1};
  long tls_ms{-1};
};

long elapsed_ms(const std::chrono::steady_clock::time_point& start) {
  return static_cast<long>(std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::steady_clock::now() - start)
                               .count());
}

bool same_network_namespace(pid_t pid) {
  char self[64] = {};
  char other[64] = {};
  const ssize_t self_len = ::readlink("/proc/self/ns/net", self, sizeof(self) - 1);
  if (self_len <= 0) return true;
  std::snprintf(other, sizeof(other), "/proc/%d/ns/net", static_cast<int>(pid));
  char target[64] = {};
  const ssize_t target_len = ::readlink(other, target, sizeof(target) - 1);
  if (target_len <= 0) return true;
  return self_len == target_len &&
         std::memcmp(self, target, static_cast<std::size_t>(self_len)) == 0;
}

bool process_running() {
  DIR* proc = ::opendir("/proc");
  if (proc == nullptr) {
    return false;
  }
  const pid_t self = ::getpid();
  const pid_t parent = ::getppid();
  bool found = false;
  while (dirent* entry = ::readdir(proc)) {
    if (entry->d_name[0] < '0' || entry->d_name[0] > '9') {
      continue;
    }
    const pid_t pid = static_cast<pid_t>(std::strtol(entry->d_name, nullptr, 10));
    if (pid == self || pid == parent) {
      continue;
    }
    if (!same_network_namespace(pid)) {
      continue;
    }
    const std::string path = std::string("/proc/") + entry->d_name + "/comm";
    std::FILE* comm = std::fopen(path.c_str(), "r");
    if (comm == nullptr) {
      continue;
    }
    char name[64] = {};
    if (std::fgets(name, sizeof(name), comm) != nullptr) {
      std::string value(name);
      while (!value.empty() && (value.back() == '\n' || value.back() == '\r')) {
        value.pop_back();
      }
      if (value == "kestrel") {
        found = true;
      }
    }
    std::fclose(comm);
    if (found) {
      break;
    }
  }
  ::closedir(proc);
  return found;
}

std::string errno_text() {
  return std::strerror(errno);
}

bool wait_fd(int fd, short events, int timeout_ms) {
  pollfd descriptor{};
  descriptor.fd = fd;
  descriptor.events = events;
  const int rc = ::poll(&descriptor, 1, timeout_ms);
  return rc > 0 && (descriptor.revents & events) != 0;
}

void append_u16(std::vector<std::uint8_t>& out, std::uint16_t value) {
  out.push_back(static_cast<std::uint8_t>(value >> 8U));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

void append_u24(std::vector<std::uint8_t>& out, std::uint32_t value) {
  out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

void append_extension(std::vector<std::uint8_t>& out, std::uint16_t type,
                      const std::vector<std::uint8_t>& data) {
  append_u16(out, type);
  append_u16(out, static_cast<std::uint16_t>(data.size()));
  out.insert(out.end(), data.begin(), data.end());
}

std::vector<std::uint8_t> build_tls_client_hello(const std::string& host) {
  std::vector<std::uint8_t> extensions;
  std::vector<std::uint8_t> sni;
  std::vector<std::uint8_t> entry;
  entry.push_back(0);
  append_u16(entry, static_cast<std::uint16_t>(host.size()));
  entry.insert(entry.end(), host.begin(), host.end());
  append_u16(sni, static_cast<std::uint16_t>(entry.size()));
  sni.insert(sni.end(), entry.begin(), entry.end());
  append_extension(extensions, 0x0000, sni);

  std::vector<std::uint8_t> groups;
  append_u16(groups, 2);
  append_u16(groups, 0x001D);
  append_extension(extensions, 0x000A, groups);

  std::vector<std::uint8_t> share;
  append_u16(share, 0x001D);
  append_u16(share, 32);
  std::array<std::uint8_t, 32> public_key{};
  rand::fill(public_key);
  share.insert(share.end(), public_key.begin(), public_key.end());
  std::vector<std::uint8_t> key_share;
  append_u16(key_share, static_cast<std::uint16_t>(share.size()));
  key_share.insert(key_share.end(), share.begin(), share.end());
  append_extension(extensions, 0x0033, key_share);

  std::vector<std::uint8_t> sigalgs;
  append_u16(sigalgs, 18);
  for (const std::uint16_t value :
       {0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807}) {
    append_u16(sigalgs, value);
  }
  append_extension(extensions, 0x000D, sigalgs);

  std::vector<std::uint8_t> versions;
  versions.push_back(2);
  append_u16(versions, 0x0304);
  append_extension(extensions, 0x002B, versions);

  std::vector<std::uint8_t> alpn;
  append_u16(alpn, 12);
  alpn.push_back(2);
  alpn.insert(alpn.end(), {'h', '2'});
  alpn.push_back(8);
  alpn.insert(alpn.end(), {'h', 't', 't', 'p', '/', '1', '.', '1'});
  append_extension(extensions, 0x0010, alpn);

  std::vector<std::uint8_t> body;
  body.push_back(0x03);
  body.push_back(0x03);
  std::array<std::uint8_t, 32> random{};
  rand::fill(random);
  body.insert(body.end(), random.begin(), random.end());
  std::array<std::uint8_t, 32> session{};
  rand::fill(session);
  body.push_back(static_cast<std::uint8_t>(session.size()));
  body.insert(body.end(), session.begin(), session.end());
  append_u16(body, 6);
  append_u16(body, 0x1301);
  append_u16(body, 0x1302);
  append_u16(body, 0x1303);
  body.push_back(1);
  body.push_back(0);
  append_u16(body, static_cast<std::uint16_t>(extensions.size()));
  body.insert(body.end(), extensions.begin(), extensions.end());

  std::vector<std::uint8_t> handshake;
  handshake.push_back(0x01);
  append_u24(handshake, static_cast<std::uint32_t>(body.size()));
  handshake.insert(handshake.end(), body.begin(), body.end());
  std::vector<std::uint8_t> record;
  record.push_back(0x16);
  record.push_back(0x03);
  record.push_back(0x01);
  append_u16(record, static_cast<std::uint16_t>(handshake.size()));
  record.insert(record.end(), handshake.begin(), handshake.end());
  return record;
}

std::string classify_tls_response(std::span<const std::uint8_t> response) {
  if (response.empty()) {
    return "eof";
  }
  if (response[0] == 0x15) {
    return "alert";
  }
  if (response[0] == 0x16) {
    return "ok";
  }
  if (response[0] == 0x17) {
    return "ok-data";
  }
  return "unknown";
}

HostResult test_host(const std::string& host, int timeout_ms) {
  HostResult result;
  result.host = host;
  const auto dns_start = std::chrono::steady_clock::now();

  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  addrinfo* addresses = nullptr;
  if (::getaddrinfo(host.c_str(), "443", &hints, &addresses) != 0 || addresses == nullptr) {
    result.dns = "no-address";
    result.result = "dns";
    result.detail = "getaddrinfo returned no address";
    result.dns_ms = elapsed_ms(dns_start);
    return result;
  }
  result.dns = "ok";
  result.dns_ms = elapsed_ms(dns_start);

  int connected = -1;
  int last_error = 0;
  const auto tcp_start = std::chrono::steady_clock::now();
  for (addrinfo* entry = addresses; entry != nullptr; entry = entry->ai_next) {
    char text[INET6_ADDRSTRLEN] = {};
    if (entry->ai_family == AF_INET) {
      const auto* address = reinterpret_cast<const sockaddr_in*>(entry->ai_addr);
      ::inet_ntop(AF_INET, &address->sin_addr, text, sizeof(text));
    } else if (entry->ai_family == AF_INET6) {
      const auto* address = reinterpret_cast<const sockaddr_in6*>(entry->ai_addr);
      ::inet_ntop(AF_INET6, &address->sin6_addr, text, sizeof(text));
    }
    const int fd = ::socket(entry->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
      last_error = errno;
      continue;
    }
    const int rc = ::connect(fd, entry->ai_addr, entry->ai_addrlen);
    if (rc == 0 || (rc < 0 && errno == EINPROGRESS)) {
      if (rc == 0 || wait_fd(fd, POLLOUT, timeout_ms)) {
        int error = 0;
        socklen_t length = sizeof(error);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0 && error == 0) {
          connected = fd;
          result.address = text;
          break;
        }
        last_error = error;
      } else {
        last_error = ETIMEDOUT;
      }
    } else {
      last_error = errno;
    }
    ::close(fd);
  }
  ::freeaddrinfo(addresses);
  result.tcp_ms = elapsed_ms(tcp_start);
  if (connected < 0) {
    result.result = last_error == ETIMEDOUT ? "timeout" : "tcp";
    result.detail = last_error == 0 ? "cannot connect" : std::strerror(last_error);
    return result;
  }

  const auto tls_start = std::chrono::steady_clock::now();
  const std::vector<std::uint8_t> hello = build_tls_client_hello(host);
  std::size_t sent = 0;
  while (sent < hello.size()) {
    const ssize_t written = ::send(connected, hello.data() + sent, hello.size() - sent, 0);
    if (written <= 0) {
      result.result = "send";
      result.detail = "send failed: " + errno_text();
      result.tls_ms = elapsed_ms(tls_start);
      ::close(connected);
      return result;
    }
    sent += static_cast<std::size_t>(written);
  }

  std::vector<std::uint8_t> response(2048);
  std::string detail;
  if (!wait_fd(connected, POLLIN, timeout_ms)) {
    result.result = "timeout";
    result.detail = "no TLS response within timeout";
  } else {
    const ssize_t received = ::recv(connected, response.data(), response.size(), 0);
    if (received < 0) {
      result.result = errno == ECONNRESET ? "reset" : "recv";
      result.detail = errno_text();
    } else if (received == 0) {
      result.result = "eof";
      result.detail = "server closed the connection";
    } else {
      result.result = classify_tls_response(
          std::span<const std::uint8_t>(response.data(), static_cast<std::size_t>(received)));
      result.detail = result.result == "ok" ? "TLS ServerHello received" : "TLS response";
    }
  }
  result.tls_ms = elapsed_ms(tls_start);
  ::close(connected);
  return result;
}

bool parse_endpoint(std::string_view text, std::string& host, std::uint16_t& port) {
  const std::size_t colon = text.rfind(':');
  if (colon == std::string_view::npos || colon == 0 || colon + 1 >= text.size()) {
    return false;
  }
  const auto number = str::parse_u64(text.substr(colon + 1));
  if (!number.has_value() || *number == 0 || *number > 65535) {
    return false;
  }
  host = std::string(text.substr(0, colon));
  port = static_cast<std::uint16_t>(*number);
  return true;
}

HostResult test_udp_endpoint(const std::string& endpoint, const std::string& kind, int timeout_ms,
                             int probes) {
  HostResult result;
  result.host = endpoint;
  result.dns = "ok";
  result.tcp_ms = 0;
  std::string host;
  std::uint16_t port = 0;
  if (!parse_endpoint(endpoint, host, port)) {
    result.result = "usage";
    result.detail = "endpoint must be HOST:PORT";
    result.dns = "error";
    return result;
  }
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  addrinfo* addresses = nullptr;
  if (::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &addresses) != 0 ||
      addresses == nullptr) {
    result.result = "dns";
    result.dns = "error";
    result.detail = "cannot resolve " + host;
    return result;
  }
  int sock = -1;
  for (addrinfo* entry = addresses; entry != nullptr; entry = entry->ai_next) {
    if (entry->ai_family != AF_INET && entry->ai_family != AF_INET6) {
      continue;
    }
    sock = ::socket(entry->ai_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0) {
      continue;
    }
    if (::connect(sock, entry->ai_addr, entry->ai_addrlen) == 0) {
      char text[INET6_ADDRSTRLEN] = {};
      if (entry->ai_family == AF_INET) {
        const auto* address = reinterpret_cast<const sockaddr_in*>(entry->ai_addr);
        ::inet_ntop(AF_INET, &address->sin_addr, text, sizeof(text));
      } else {
        const auto* address = reinterpret_cast<const sockaddr_in6*>(entry->ai_addr);
        ::inet_ntop(AF_INET6, &address->sin6_addr, text, sizeof(text));
      }
      result.address = text;
      break;
    }
    ::close(sock);
    sock = -1;
  }
  ::freeaddrinfo(addresses);
  if (sock < 0) {
    result.result = "udp";
    result.detail = "cannot create UDP socket";
    return result;
  }

  std::vector<std::uint8_t> request;
  std::vector<std::uint8_t> txid;
  std::uint32_t ssrc = 0;
  if (kind == "stun") {
    request.resize(20);
    request[0] = 0x00;
    request[1] = 0x01;
    request[2] = 0x00;
    request[3] = 0x00;
    request[4] = 0x21;
    request[5] = 0x12;
    request[6] = 0xA4;
    request[7] = 0x42;
    txid.resize(12);
    rand::fill(txid);
    std::memcpy(request.data() + 8, txid.data(), txid.size());
  } else if (kind == "discovery" || kind == "discord") {
    request.assign(74, 0);
    request[0] = 0x00;
    request[1] = 0x01;
    request[2] = 0x00;
    request[3] = 0x46;
    ssrc = rand::u32();
    request[4] = static_cast<std::uint8_t>((ssrc >> 24) & 0xFFu);
    request[5] = static_cast<std::uint8_t>((ssrc >> 16) & 0xFFu);
    request[6] = static_cast<std::uint8_t>((ssrc >> 8) & 0xFFu);
    request[7] = static_cast<std::uint8_t>(ssrc & 0xFFu);
  } else {
    ::close(sock);
    result.result = "usage";
    result.detail = "unknown probe kind";
    return result;
  }

  std::vector<long> rtts;
  int replies = 0;
  std::string last_error;
  for (int attempt = 0; attempt < probes; ++attempt) {
    const auto start = std::chrono::steady_clock::now();
    const ssize_t sent = ::send(sock, request.data(), request.size(), 0);
    if (sent != static_cast<ssize_t>(request.size())) {
      last_error = "send: " + errno_text();
      break;
    }
    bool matched = false;
    for (;;) {
      const auto now = std::chrono::steady_clock::now();
      const long elapsed = static_cast<long>(
          std::chrono::duration_cast<std::chrono::milliseconds>(now - start).count());
      const int remaining = timeout_ms - static_cast<int>(elapsed);
      if (remaining <= 0 || !wait_fd(sock, POLLIN, remaining)) {
        last_error = "no matching response within timeout";
        break;
      }
      std::vector<std::uint8_t> response(2048);
      const ssize_t received = ::recv(sock, response.data(), response.size(), 0);
      if (received <= 0) {
        last_error = "recv: " + errno_text();
        break;
      }
      const std::size_t size = static_cast<std::size_t>(received);
      bool valid = false;
      if (kind == "stun") {
        valid = size >= 20 && response[0] == 0x01 && response[1] == 0x01 && response[4] == 0x21 &&
                response[5] == 0x12 && response[6] == 0xA4 && response[7] == 0x42 &&
                std::memcmp(response.data() + 8, txid.data(), 12) == 0;
      } else {
        valid = size >= 74 && response[0] == 0x00 && response[1] == 0x02 &&
                std::memcmp(response.data() + 4, request.data() + 4, 4) == 0;
      }
      if (!valid) {
        // Kestrel's own fake datagram (or the server's reply to it) can arrive
        // first; ignore it and keep waiting for our transaction.
        continue;
      }
      matched = true;
      break;
    }
    if (!matched) {
      continue;
    }
    ++replies;
    rtts.push_back(elapsed_ms(start));
  }
  ::close(sock);
  if (rtts.empty()) {
    result.result = "timeout";
    result.detail = last_error.empty() ? "no response" : last_error;
    result.tls_ms = -1;
    return result;
  }
  std::sort(rtts.begin(), rtts.end());
  result.tls_ms = rtts[rtts.size() / 2];
  if (replies < probes) {
    result.result = "loss";
    result.detail = "replies " + std::to_string(replies) + "/" + std::to_string(probes) + " (" +
                    last_error + ")";
    return result;
  }
  result.result = "ok";
  result.detail = (kind == "stun" ? "STUN reply " : "Discord IP Discovery reply ") +
                  std::to_string(replies) + "/" + std::to_string(probes);
  return result;
}

void print_json(const std::vector<HostResult>& results, const std::string& config_path) {
  std::printf("{\"mode\":\"%s\",\"results\":[", config_path.empty() ? "baseline" : "kestrel");
  for (std::size_t index = 0; index < results.size(); ++index) {
    if (index != 0) {
      std::fputc(',', stdout);
    }
    const HostResult& result = results[index];
    std::printf(
        "{\"host\":\"%s\",\"address\":\"%s\",\"dns\":\"%s\",\"result\":\"%s\","
        "\"detail\":\"%s\",\"dns_ms\":%ld,\"tcp_ms\":%ld,\"tls_ms\":%ld}",
        log::json_escape(result.host).c_str(), log::json_escape(result.address).c_str(),
        log::json_escape(result.dns).c_str(), log::json_escape(result.result).c_str(),
        log::json_escape(result.detail).c_str(), result.dns_ms, result.tcp_ms, result.tls_ms);
  }
  std::fputs("]}\n", stdout);
}

void print_text(const std::vector<HostResult>& results) {
  std::printf("%-28s %-8s %-7s %-7s %-7s %s\n", "host", "dns", "dns-ms", "tcp-ms", "tls-ms",
              "result");
  for (const HostResult& result : results) {
    std::printf("%-28s %-8s %-7ld %-7ld %-7ld %s", result.host.c_str(), result.dns.c_str(),
                result.dns_ms, result.tcp_ms, result.tls_ms, result.result.c_str());
    if (!result.detail.empty()) {
      std::printf(" (%s)", result.detail.c_str());
    }
    std::fputc('\n', stdout);
  }
}

}  // namespace

int run_test(int argc, char** argv, const GlobalOpts& /*global*/) {
  TestOptions options;
  for (int i = 1; i < argc; ++i) {
    const std::string_view argument = argv[i];
    if (argument == "--help" || argument == "-h") {
      print_command_help(stdout, "test");
      return 0;
    }
    if (argument == "--json") {
      options.json = true;
      continue;
    }
    if (argument == "--baseline") {
      options.config_path.clear();
      options.baseline = true;
      continue;
    }
    if (argument == "--udp") {
      options.udp = true;
      continue;
    }
    const auto value = [&](std::string_view name) -> Result<std::string> {
      if (i + 1 >= argc) {
        return fail(Err::usage, std::string(name) + ": missing value");
      }
      ++i;
      return std::string(argv[i]);
    };
    if (argument == "--host") {
      const auto parsed = value(argument);
      if (!parsed) {
        std::fprintf(stderr, "kestrel: %s\n", parsed.error().message.c_str());
        return 1;
      }
      options.hosts.push_back(*parsed);
    } else if (argument == "--list") {
      const auto parsed = value(argument);
      if (!parsed) {
        std::fprintf(stderr, "kestrel: %s\n", parsed.error().message.c_str());
        return 1;
      }
      options.list_path = *parsed;
    } else if (argument == "--config") {
      const auto parsed = value(argument);
      if (!parsed) {
        std::fprintf(stderr, "kestrel: %s\n", parsed.error().message.c_str());
        return 1;
      }
      options.config_path = *parsed;
    } else if (argument == "--endpoint") {
      const auto parsed = value(argument);
      if (!parsed) {
        std::fprintf(stderr, "kestrel: %s\n", parsed.error().message.c_str());
        return 1;
      }
      options.endpoints.push_back(*parsed);
    } else if (argument == "--kind") {
      const auto parsed = value(argument);
      if (!parsed) {
        std::fprintf(stderr, "kestrel: %s\n", parsed.error().message.c_str());
        return 1;
      }
      options.probe_kind = *parsed;
    } else if (argument == "--probes") {
      const auto parsed = value(argument);
      if (!parsed) {
        std::fprintf(stderr, "kestrel: %s\n", parsed.error().message.c_str());
        return 1;
      }
      const auto number = str::parse_u64(*parsed);
      if (!number.has_value() || *number < 1 || *number > 10) {
        std::fprintf(stderr, "kestrel: --probes: expected 1..10\n");
        return 1;
      }
      options.probes = static_cast<int>(*number);
    } else if (argument == "--timeout-ms") {
      const auto parsed = value(argument);
      if (!parsed) {
        std::fprintf(stderr, "kestrel: %s\n", parsed.error().message.c_str());
        return 1;
      }
      const auto number = str::parse_u64(*parsed);
      if (!number.has_value() || *number < 100 || *number > 30'000) {
        std::fprintf(stderr, "kestrel: --timeout-ms: expected 100..30000\n");
        return 1;
      }
      options.timeout_ms = static_cast<int>(*number);
    } else {
      std::fprintf(stderr, "kestrel: unknown test option '%s'\n", std::string(argument).c_str());
      return 1;
    }
  }

  if (!options.list_path.empty()) {
    std::FILE* input = std::fopen(options.list_path.c_str(), "r");
    if (input == nullptr) {
      std::fprintf(stderr, "kestrel: cannot open list '%s'\n", options.list_path.c_str());
      return 1;
    }
    char line[512];
    while (std::fgets(line, sizeof(line), input) != nullptr) {
      std::string value(line);
      const std::size_t hash = value.find('#');
      if (hash != std::string::npos) {
        value.resize(hash);
      }
      value = str::trim(value);
      if (!value.empty()) {
        options.hosts.push_back(value);
      }
    }
    std::fclose(input);
  }
  if (options.udp) {
    for (const std::string& host : options.hosts) {
      options.endpoints.push_back(host);
    }
    if (options.endpoints.empty()) {
      std::fputs(
          "usage: kestrel test --udp (--config FILE | --baseline) "
          "(--endpoint HOST:PORT ... | --list FILE) [--kind stun|discovery] "
          "[--probes N] [--json] [--timeout-ms N]\n",
          stderr);
      return 1;
    }
    if (options.probe_kind != "stun" && options.probe_kind != "discovery" &&
        options.probe_kind != "discord") {
      std::fprintf(stderr, "kestrel: --kind: expected stun or discovery\n");
      return 1;
    }
  } else if (options.hosts.empty()) {
    std::fputs(
        "usage: kestrel test (--config FILE | --baseline) "
        "(--host HOST | --list FILE) [--json] [--timeout-ms N]\n",
        stderr);
    return 1;
  }

  const auto daemon_state = ctl_request(ctl_client_socket_path(), "status");
  const bool daemon_running = daemon_state.has_value() || process_running();
  if (!options.config_path.empty()) {
    if (!daemon_running) {
      std::fputs("kestrel: --config test needs a running kestrel; start the service first\n",
                 stderr);
      return 1;
    }
    const auto config = cfg::load_config_file(options.config_path);
    if (!config) {
      std::fprintf(stderr, "kestrel: %s\n", config.error().message.c_str());
      return 1;
    }
    const auto compiled = cfg::compile(*config);
    if (!compiled) {
      std::fprintf(stderr, "kestrel: %s\n", compiled.error().message.c_str());
      return 1;
    }
  } else if (!options.baseline) {
    std::fputs(
        "kestrel: choose --config FILE to test through kestrel, or --baseline "
        "to test the direct network path\n",
        stderr);
    return 1;
  }
  if (options.baseline && daemon_running) {
    std::fputs(
        "kestrel: baseline test requires kestrel to be stopped; "
        "use --config FILE to test through the daemon\n",
        stderr);
    return 1;
  }
  if (!options.json) {
    if (options.baseline) {
      std::puts("mode: baseline (direct network)");
    } else {
      std::printf("mode: config %s (through the running daemon)\n", options.config_path.c_str());
    }
  }

  std::vector<HostResult> results;
  if (options.udp) {
    results.reserve(options.endpoints.size());
    for (const std::string& endpoint : options.endpoints) {
      results.push_back(
          test_udp_endpoint(endpoint, options.probe_kind, options.timeout_ms, options.probes));
    }
  } else {
    results.reserve(options.hosts.size());
    for (const std::string& host : options.hosts) {
      results.push_back(test_host(host, options.timeout_ms));
    }
  }
  if (options.json) {
    print_json(results, options.config_path);
  } else {
    print_text(results);
  }
  for (const HostResult& result : results) {
    if (result.result != "ok" && result.result != "ok-data") {
      return 1;
    }
  }
  return 0;
}

}  // namespace kestrel::app
