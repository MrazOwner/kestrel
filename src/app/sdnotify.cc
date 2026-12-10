#include "app/sdnotify.h"

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <string>

namespace kestrel::app {

namespace {

bool send_message(std::string_view text) {
  const char* path = std::getenv("NOTIFY_SOCKET");
  if (path == nullptr || path[0] == '\0') {
    return false;
  }

  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  socklen_t length = 0;

  const std::size_t path_length = std::strlen(path);
  if (path[0] == '@') {
    // Abstract namespace socket: the leading '@' becomes a NUL byte.
    if (path_length >= sizeof(address.sun_path)) {
      return false;
    }
    address.sun_path[0] = '\0';
    std::memcpy(address.sun_path + 1, path + 1, path_length - 1);
    length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path_length);
  } else {
    if (path_length >= sizeof(address.sun_path)) {
      return false;
    }
    std::memcpy(address.sun_path, path, path_length);
    length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path_length + 1);
  }

  const int socket = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (socket < 0) {
    return false;
  }
  const ssize_t sent = ::sendto(socket, text.data(), text.size(), MSG_NOSIGNAL,
                                reinterpret_cast<const sockaddr*>(&address), length);
  ::close(socket);
  return sent == static_cast<ssize_t>(text.size());
}

}  // namespace

bool notify_available() {
  const char* path = std::getenv("NOTIFY_SOCKET");
  return path != nullptr && path[0] != '\0';
}

void notify_ready() {
  send_message("READY=1");
}

void notify_watchdog() {
  send_message("WATCHDOG=1");
}

void notify_stopping() {
  send_message("STOPPING=1");
}

void notify_status(std::string_view status) {
  std::string message = "STATUS=";
  message.append(status);
  send_message(message);
}

}  // namespace kestrel::app
