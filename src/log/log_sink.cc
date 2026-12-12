#include "log/log_sink.h"

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <string>
#include <string_view>

namespace kestrel::log {

void StderrSink::write(std::string_view line) {
  std::string buffer;
  buffer.reserve(line.size() + 1);
  buffer.append(line);
  buffer.push_back('\n');

#ifdef _WIN32
  static_cast<void>(std::fwrite(buffer.data(), 1, buffer.size(), stderr));
  static_cast<void>(std::fflush(stderr));
#else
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
#endif
}

bool StderrSink::is_tty() const {
#ifdef _WIN32
  return ::_isatty(::_fileno(stderr)) == 1;
#else
  return ::isatty(STDERR_FILENO) == 1;
#endif
}

}  // namespace kestrel::log
