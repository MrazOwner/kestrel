#pragma once

#include <cstdint>
#include <initializer_list>
#include <mutex>
#include <optional>
#include <string_view>

#include "log/log_event.h"
#include "log/log_fmt.h"
#include "log/log_level.h"
#include "log/log_sink.h"

namespace kestrel::log {

enum class Format : std::uint8_t { pretty, plain, json };

[[nodiscard]] std::optional<Format> parse_format(std::string_view text);

class Logger {
 public:
  explicit Logger(Sink* sink);

  void configure(Level level, Format format);
  void set_color(bool enabled);

  void log(Level level, Sub sub, Event event, std::string_view message,
           std::initializer_list<Field> fields = {});

  [[nodiscard]] Level level() const;
  [[nodiscard]] Format format() const;
  [[nodiscard]] bool enabled(Level level) const;
  void flush();

 private:
  mutable std::mutex mutex_;
  Level level_{Level::info};
  Format format_{Format::pretty};
  bool color_{true};
  Sink* sink_;
};

[[nodiscard]] Logger& logger();

// Last-resort reporting that does not depend on the configured logger. Used
// before configuration is parsed and when configuration itself is broken.
void bootstrap_error(std::string_view message);

inline void log_err(Sub sub, Event event, std::string_view message,
                    std::initializer_list<Field> fields = {}) {
  logger().log(Level::err, sub, event, message, fields);
}

inline void log_warn(Sub sub, Event event, std::string_view message,
                     std::initializer_list<Field> fields = {}) {
  logger().log(Level::warn, sub, event, message, fields);
}

inline void log_info(Sub sub, Event event, std::string_view message,
                     std::initializer_list<Field> fields = {}) {
  logger().log(Level::info, sub, event, message, fields);
}

inline void log_debug(Sub sub, Event event, std::string_view message,
                      std::initializer_list<Field> fields = {}) {
  logger().log(Level::debug, sub, event, message, fields);
}

inline void log_trace(Sub sub, Event event, std::string_view message,
                      std::initializer_list<Field> fields = {}) {
  logger().log(Level::trace, sub, event, message, fields);
}

}  // namespace kestrel::log
