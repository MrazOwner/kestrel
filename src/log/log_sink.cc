#include "log/log_sink.h"

#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <string>

namespace kestrel::log {

void StderrSink::write(std::string_view line) {
  std::string buffer;
  buffer.reserve(line.size() + 1);
  buffer.append(line);
  buffer.push_back('\n');

  std::size_t offset = 0;
  while (offset < buffer.size()) {
    const ssize_t written = ::write(STDERR_FILENO, buffer.data() + offset, buffer.size() - offset);
    if (written < 0) {
      if (errno == EINTR) {
        continue;
      }
      return;  // Logging must never take the process down.
    }
    offset += static_cast<std::size_t>(written);
  }
}

bool StderrSink::is_tty() const {
  return ::isatty(STDERR_FILENO) == 1;
}

}  // namespace kestrel::log
