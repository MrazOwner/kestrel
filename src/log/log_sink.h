#pragma once

#include <string_view>

namespace kestrel::log {

// A log destination. Implementations must be thread-safe by themselves or be
// used exclusively under the Logger mutex (the StderrSink below relies on the
// latter: one atomic write(2) per record).
class Sink {
 public:
  Sink() = default;
  Sink(const Sink&) = delete;
  Sink& operator=(const Sink&) = delete;
  virtual ~Sink() = default;

  virtual void write(std::string_view line) = 0;
  [[nodiscard]] virtual bool is_tty() const {
    return false;
  }
  virtual void flush() {}
};

class StderrSink final : public Sink {
 public:
  void write(std::string_view line) override;
  [[nodiscard]] bool is_tty() const override;
};

}  // namespace kestrel::log
