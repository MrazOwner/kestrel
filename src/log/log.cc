#include "log/log.h"

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

#include <cerrno>
#include <cstdio>
#include <string>

#include <optional>
#include <string_view>
#include "util/str.h"
#include "util/time.h"

namespace kestrel::log {

namespace {

StderrSink& stderr_sink() {
  static StderrSink sink;
  return sink;
}

std::string prefix() {
  return "kestrel: error: ";
}

}  // namespace

std::optional<Format> parse_format(std::string_view text) {
  const std::string lowered = str::to_lower(str::trim(text));
  if (lowered == "pretty") {
    return Format::pretty;
  }
  if (lowered == "plain") {
    return Format::plain;
  }
  if (lowered == "json") {
    return Format::json;
  }
  return std::nullopt;
}

Logger::Logger(Sink* sink) : sink_(sink) {}

void Logger::configure(Level level, Format format) {
  std::lock_guard lock(mutex_);
  level_ = level;
  format_ = format;
}

void Logger::set_color(bool enabled) {
  std::lock_guard lock(mutex_);
  color_ = enabled;
}

Level Logger::level() const {
  std::lock_guard lock(mutex_);
  return level_;
}

Format Logger::format() const {
  std::lock_guard lock(mutex_);
  return format_;
}

bool Logger::enabled(Level level) const {
  std::lock_guard lock(mutex_);
  return is_enabled(level_, level);
}

void Logger::log(Level level, Sub sub, Event event, std::string_view message,
                 std::initializer_list<Field> fields) {
  std::lock_guard lock(mutex_);
  if (!is_enabled(level_, level)) {
    return;
  }

  Record record;
  record.ts = time::rfc3339_now();
  record.level = level;
  record.sub = sub;
  record.event = event;
  record.msg = std::string(message);
  record.fields.reserve(fields.size());
  for (const Field& field : fields) {
    record.fields.push_back(field);
  }

  std::string line;
  switch (format_) {
    case Format::pretty:
      line = format_pretty(record, color_ && sink_->is_tty());
      break;
    case Format::plain:
      line = format_plain(record);
      break;
    case Format::json:
      line = format_json(record);
      break;
  }
  sink_->write(line);
}

void Logger::flush() {
  sink_->flush();
}

Logger& logger() {
  static Logger instance(&stderr_sink());
  return instance;
}

void bootstrap_error(std::string_view message) {
  std::string line = prefix();
  line.append(message);
  line.push_back('\n');

#ifdef _WIN32
  static_cast<void>(std::fwrite(line.data(), 1, line.size(), stderr));
  static_cast<void>(std::fflush(stderr));
#else
  std::size_t offset = 0;
  while (offset < line.size()) {
    const ssize_t written = ::write(STDERR_FILENO, line.data() + offset, line.size() - offset);
    if (written < 0) {
      if (errno == EINTR) {
        continue;
      }
      return;
    }
    offset += static_cast<std::size_t>(written);
  }
#endif
}

}  // namespace kestrel::log
