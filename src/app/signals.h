#pragma once

namespace kestrel::app {

// Signal handling through signalfd: signals are blocked in the process and
// delivered as readable events on fd(), so the poll loop never gets EINTR races.
class Signals {
 public:
  Signals();
  ~Signals();
  Signals(const Signals&) = delete;
  Signals& operator=(const Signals&) = delete;

  [[nodiscard]] int fd() const {
    return fd_;
  }

  // Returns the next pending signal number, or -1 when nothing is pending.
  [[nodiscard]] int next() const;

 private:
  int fd_{-1};
};

}  // namespace kestrel::app
