#include "app/auto_rtc.h"

#include <netdb.h>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include "util/str.h"

namespace kestrel::app::autotool {

namespace {

bool is_rtc_voice_port(unsigned port) {
  return (port >= 50000 && port <= 50100) || (port >= 19294 && port <= 19344);
}

bool is_rtc_voice_ip(const std::string& ip) {
  unsigned octets[4] = {};
  int count = 0;
  std::size_t start = 0;
  while (start <= ip.size() && count < 4) {
    const std::size_t dot = ip.find('.', start);
    const std::string_view piece = std::string_view(ip).substr(
        start, dot == std::string::npos ? std::string::npos : dot - start);
    const auto number = str::parse_u64(piece);
    if (!number.has_value() || *number > 255) return false;
    octets[count++] = static_cast<unsigned>(*number);
    if (dot == std::string::npos) break;
    start = dot + 1;
  }
  if (count != 4) return false;
  const unsigned a = octets[0];
  const unsigned b = octets[1];
  if (a == 162 && (b == 158 || b == 159)) return true;
  if (a == 104 && b >= 16 && b <= 31) return true;
  if (a == 172 && b >= 64 && b <= 71) return true;
  if (a == 34 || a == 35) return true;
  if (a == 66 && b == 22) return true;
  return false;
}

std::string detect_active_rtc_endpoint_impl() {
  // Connected UDP sockets (common for voice media).
  if (std::FILE* file = std::fopen("/proc/net/udp", "r")) {
    char line[1024];
    bool first = true;
    while (std::fgets(line, sizeof(line), file) != nullptr) {
      if (first) {
        first = false;
        continue;
      }
      std::string text(line);
      std::vector<std::string> fields;
      std::size_t pos = 0;
      while (pos < text.size()) {
        while (pos < text.size() && std::isspace(static_cast<unsigned char>(text[pos]))) ++pos;
        if (pos >= text.size()) break;
        const std::size_t end = text.find_first_of(" \t\r\n", pos);
        fields.push_back(
            text.substr(pos, end == std::string::npos ? std::string::npos : end - pos));
        if (end == std::string::npos) break;
        pos = end;
      }
      if (fields.size() < 4) continue;
      const std::string& remote = fields[2];
      const std::size_t colon = remote.find(':');
      if (colon == std::string::npos) continue;
      const std::string port_text = remote.substr(colon + 1);
      char* port_end = nullptr;
      const unsigned long port = std::strtoul(port_text.c_str(), &port_end, 16);
      if (port_end == port_text.c_str() || *port_end != '\0' ||
          !is_rtc_voice_port(static_cast<unsigned>(port))) {
        continue;
      }
      const std::string hex = remote.substr(0, colon);
      if (hex.size() != 8) continue;
      unsigned char bytes[4] = {};
      for (int i = 0; i < 4; ++i) {
        const std::string part = hex.substr(static_cast<std::size_t>(i) * 2, 2);
        char* part_end = nullptr;
        const unsigned long byte = std::strtoul(part.c_str(), &part_end, 16);
        if (part_end == part.c_str() || *part_end != '\0') break;
        bytes[i] = static_cast<unsigned char>(byte);
      }
      const std::string ip = std::to_string(bytes[3]) + "." + std::to_string(bytes[2]) + "." +
                             std::to_string(bytes[1]) + "." + std::to_string(bytes[0]);
      if (is_rtc_voice_ip(ip)) {
        std::fclose(file);
        return ip + ":" + std::to_string(port);
      }
    }
    std::fclose(file);
  }
  // Unconnected UDP flows are visible in conntrack (root only).
  if (std::FILE* file = std::fopen("/proc/net/nf_conntrack", "r")) {
    char line[2048];
    while (std::fgets(line, sizeof(line), file) != nullptr) {
      const std::string text(line);
      if (text.find("udp") == std::string::npos) continue;
      std::string dst;
      unsigned dport = 0;
      std::size_t pos = 0;
      while (pos < text.size()) {
        while (pos < text.size() && std::isspace(static_cast<unsigned char>(text[pos]))) ++pos;
        if (pos >= text.size()) break;
        const std::size_t end = text.find_first_of(" \t\r\n", pos);
        const std::string token =
            text.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
        if (token.rfind("dst=", 0) == 0) dst = token.substr(4);
        if (token.rfind("dport=", 0) == 0) {
          const auto port = str::parse_u64(token.substr(6));
          if (port.has_value()) dport = static_cast<unsigned>(*port);
        }
        if (end == std::string::npos) break;
        pos = end;
      }
      if (dport != 0 && is_rtc_voice_port(dport) && is_rtc_voice_ip(dst)) {
        std::fclose(file);
        return dst + ":" + std::to_string(dport);
      }
    }
    std::fclose(file);
  }
  return {};
}

}  // namespace

namespace {

bool host_resolves(const std::string& host) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* addresses = nullptr;
  const int code = ::getaddrinfo(host.c_str(), "443", &hints, &addresses);
  if (addresses != nullptr) {
    ::freeaddrinfo(addresses);
  }
  return code == 0;
}

}  // namespace

std::size_t filter_resolvable_hosts(std::vector<std::string>& hosts) {
  std::vector<std::string> kept;
  kept.reserve(hosts.size());
  for (const std::string& host : hosts) {
    if (host.find(':') != std::string::npos || host_resolves(host)) {
      kept.push_back(host);
    } else {
      std::fprintf(stderr, "kestrel: skipping test host '%s': DNS does not resolve\n",
                   host.c_str());
    }
  }
  hosts = std::move(kept);
  return hosts.size();
}

std::string detect_active_rtc_endpoint() {
  return detect_active_rtc_endpoint_impl();
}

std::string json_escape(std::string_view value) {
  std::string out;
  for (const char c : value) {
    if (c == '"' || c == '\\') out.push_back('\\');
    if (c == '\n') {
      out += "\\n";
    } else {
      out.push_back(c);
    }
  }
  return out;
}

}  // namespace kestrel::app::autotool
