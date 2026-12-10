#include "app/signals.h"

#include <sys/signalfd.h>
#include <unistd.h>
#include <csignal>

#include <array>

namespace kestrel::app {

namespace {

constexpr std::array<int, 5> k_handled = {SIGTERM, SIGINT, SIGHUP, SIGUSR1, SIGUSR2};

}  // namespace

Signals::Signals() {
  sigset_t mask;
  sigemptyset(&mask);
  for (const int signal : k_handled) {
    sigaddset(&mask, signal);
  }
  if (::sigprocmask(SIG_BLOCK, &mask, nullptr) != 0) {
    return;
  }
  fd_ = ::signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
}

Signals::~Signals() {
  if (fd_ >= 0) {
    ::close(fd_);
  }
}

int Signals::next() const {
  if (fd_ < 0) {
    return -1;
  }
  signalfd_siginfo info{};
  const ssize_t length = ::read(fd_, &info, sizeof(info));
  if (length != static_cast<ssize_t>(sizeof(info))) {
    return -1;
  }
  return static_cast<int>(info.ssi_signo);
}

}  // namespace kestrel::app
