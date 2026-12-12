#include "app/ctl.h"

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <dirent.h>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>

#include "capture/capture.h"
#include "engine/engine_explain.h"
#include "engine/engine_pipeline.h"
#include "engine/engine_stats.h"
#include "log/log_fmt.h"
#include "nfqueue/nfq.h"
#include "util/str.h"

namespace kestrel::app {

namespace {

std::string errno_text(int code) {
  return std::strerror(code);
}

std::string queue_summary(const nfq::Nfq* queue) {
  if (queue == nullptr) {
    return "queue=off";
  }
  const nfq::NfqStats& stats = queue->stats();
  std::string out;
  const auto add = [&out](std::string_view key, std::uint64_t value) {
    if (!out.empty()) {
      out.push_back(' ');
    }
    out.append(key);
    out.push_back('=');
    out.append(str::from_u64(value));
  };
  add("packets_out", stats.egress_seen);
  add("packets_in", stats.ingress_seen);
  add("accepted", stats.accepted);
  add("dropped", stats.dropped);
  add("held_now", queue->held_count());
  add("malformed", stats.malformed);
  add("truncated", stats.truncated);
  return out;
}

std::string build_status(const CtlContext& context, bool json) {
  const std::uint64_t now_ms =
      static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now().time_since_epoch())
                                     .count());
  const std::uint64_t uptime_s = context.started_ms == 0 || now_ms < context.started_ms
                                     ? 0
                                     : (now_ms - context.started_ms) / 1000;
  const std::string capture_text =
      context.capture == nullptr ? std::string("off") : context.capture->pcap_path();
  const std::uint64_t ring_size = context.capture == nullptr ? 0 : context.capture->ring_size();
  const std::string counters =
      context.pipeline == nullptr ? std::string() : engine::format_text(context.pipeline->stats());
  const std::uint64_t flows = context.pipeline == nullptr ? 0 : context.pipeline->flow_count();

  if (!json) {
    std::string out;
    out.append("state=ready\n");
    out.append("uptime_s=");
    out.append(str::from_u64(uptime_s));
    out.push_back('\n');
    out.append("flows=");
    out.append(str::from_u64(flows));
    out.push_back('\n');
    out.append("capture=");
    out.append(capture_text);
    out.push_back('\n');
    out.append("ring=");
    out.append(str::from_u64(ring_size));
    out.push_back('\n');
    out.append("socket=");
    out.append(context.socket_path);
    out.push_back('\n');
    out.append("counters=");
    out.append(counters);
    out.push_back('\n');
    out.append(queue_summary(context.queue));
    out.push_back('\n');
    return out;
  }

  std::string out = "{\"state\":\"ready\",\"uptime_s\":";
  out.append(str::from_u64(uptime_s));
  out.append(",\"flows\":");
  out.append(str::from_u64(flows));
  out.append(",\"capture\":\"");
  out.append(log::json_escape(capture_text));
  out.append("\",\"ring\":");
  out.append(str::from_u64(ring_size));
  out.append(",\"socket\":\"");
  out.append(log::json_escape(context.socket_path));
  out.append("\",\"counters\":\"");
  out.append(log::json_escape(counters));
  out.append("\",\"queue\":\"");
  out.append(log::json_escape(queue_summary(context.queue)));
  out.append("\"}\n");
  return out;
}

std::string build_dump(const CtlContext& context, std::size_t limit, bool json) {
  if (context.pipeline == nullptr) {
    return json ? "[]\n" : "reason=none\n";
  }
  const auto explanations = context.pipeline->recent_explanations(limit);
  if (json) {
    std::string out = "[";
    bool first = true;
    for (const engine::Explanation& explanation : explanations) {
      if (!first) {
        out.push_back(',');
      }
      first = false;
      out.append(engine::format_json(explanation));
    }
    out.append("]\n");
    return out;
  }
  std::string out;
  for (const engine::Explanation& explanation : explanations) {
    out.append(engine::format_text(explanation));
    out.push_back('\n');
  }
  if (out.empty()) {
    out = "reason=none (no decisions recorded yet)\n";
  }
  return out;
}

std::string handle_command(const std::string& command, const CtlContext& context) {
  if (command == "status") {
    return build_status(context, false);
  }
  if (command == "status json") {
    return build_status(context, true);
  }
  if (command == "stats") {
    return context.pipeline == nullptr ? "counters=\n"
                                       : engine::format_text(context.pipeline->stats()) + "\n";
  }
  if (command.rfind("dump", 0) == 0) {
    std::size_t limit = 20;
    bool json = false;
    std::size_t position = 4;
    while (position < command.size()) {
      while (position < command.size() && command[position] == ' ') {
        ++position;
      }
      const std::size_t start = position;
      while (position < command.size() && command[position] != ' ') {
        ++position;
      }
      const std::string_view token(command.data() + start, position - start);
      if (token == "json") {
        json = true;
      } else if (!token.empty()) {
        const auto value = str::parse_u64(token);
        if (value.has_value()) {
          limit = static_cast<std::size_t>(*value);
        }
      }
    }
    return build_dump(context, limit, json);
  }
  return "error=unknown_command\n";
}

std::string read_command(int fd) {
  timeval timeout{};
  timeout.tv_sec = 1;
  (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  std::string command;
  char symbol = 0;
  while (command.size() < 256) {
    const ssize_t received = ::recv(fd, &symbol, 1, 0);
    if (received <= 0) {
      break;
    }
    if (symbol == '\n') {
      break;
    }
    command.push_back(symbol);
  }
  return command;
}

void send_all(int fd, std::string_view text) {
  std::size_t sent = 0;
  while (sent < text.size()) {
    const ssize_t written = ::send(fd, text.data() + sent, text.size() - sent, MSG_NOSIGNAL);
    if (written <= 0) {
      return;
    }
    sent += static_cast<std::size_t>(written);
  }
}

}  // namespace

std::string ctl_socket_path() {
  if (const char* override_path = std::getenv("KESTREL_SOCKET");
      override_path != nullptr && *override_path != '\0') {
    return override_path;
  }
  if (const char* runtime_dir = std::getenv("XDG_RUNTIME_DIR");
      runtime_dir != nullptr && *runtime_dir != '\0') {
    return std::string(runtime_dir) + "/kestrel.sock";
  }
  return "/tmp/kestrel-" + std::to_string(::getuid()) + ".sock";
}

std::string ctl_client_socket_path() {
  if (const char* override_path = std::getenv("KESTREL_SOCKET");
      override_path != nullptr && *override_path != '\0') {
    return override_path;
  }
  if (const char* runtime_dir = std::getenv("XDG_RUNTIME_DIR");
      runtime_dir != nullptr && *runtime_dir != '\0') {
    const std::string user_path = std::string(runtime_dir) + "/kestrel.sock";
    if (::access(user_path.c_str(), F_OK) == 0) {
      return user_path;
    }
  }
  constexpr const char* system_path = "/run/kestrel/kestrel.sock";
  if (::access(system_path, F_OK) == 0) {
    return system_path;
  }
  // Fallback for daemons running under another uid (old units, user+net
  // namespace runs): /tmp/kestrel-<uid>.sock.
  if (DIR* dir = ::opendir("/tmp"); dir != nullptr) {
    while (const dirent* entry = ::readdir(dir)) {
      const std::string name = entry->d_name;
      if (name.rfind("kestrel-", 0) == 0 && name.size() > 12 &&
          name.compare(name.size() - 5, 5, ".sock") == 0) {
        const std::string candidate = "/tmp/" + name;
        if (::access(candidate.c_str(), F_OK) == 0) {
          ::closedir(dir);
          return candidate;
        }
      }
    }
    ::closedir(dir);
  }
  return ctl_socket_path();
}

Result<int> ctl_listen(const std::string& path) {
  if (path.size() >= sizeof(sockaddr_un::sun_path)) {
    return fail(Err::io, "control socket path is too long: " + path);
  }
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return fail(Err::io, "control socket: " + errno_text(errno));
  }
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, path.c_str(), path.size());
  ::unlink(path.c_str());
  if (::bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
    const std::string error = errno_text(errno);
    ::close(fd);
    return fail(Err::io, "control socket bind: " + error);
  }
  (void)::chmod(path.c_str(), 0666);
  if (::listen(fd, 8) != 0) {
    const std::string error = errno_text(errno);
    ::close(fd);
    ::unlink(path.c_str());
    return fail(Err::io, "control socket listen: " + error);
  }
  return fd;
}

void ctl_serve(int listen_fd, const CtlContext& context) {
  for (;;) {
    const int client = ::accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
    if (client < 0) {
      if (errno == EINTR) {
        continue;
      }
      return;  // EAGAIN: all pending clients served
    }
    const std::string command = read_command(client);
    send_all(client, handle_command(command, context));
    ::close(client);
  }
}

Result<std::string> ctl_request(const std::string& path, std::string_view command) {
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return fail(Err::io, "control socket: " + errno_text(errno));
  }
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, path.c_str(), path.size());
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
    const std::string error = errno_text(errno);
    ::close(fd);
    return fail(Err::io, "cannot connect to " + path + ": " + error);
  }
  std::string request(command);
  request.push_back('\n');
  send_all(fd, request);
  std::string response;
  char buffer[4096];
  for (;;) {
    const ssize_t received = ::recv(fd, buffer, sizeof(buffer), 0);
    if (received <= 0) {
      break;
    }
    response.append(buffer, static_cast<std::size_t>(received));
  }
  ::close(fd);
  return response;
}

}  // namespace kestrel::app
