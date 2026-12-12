#include <array>
#include "nfqueue/nfq.h"

#include <cerrno>
#include <cstring>
#include <string>

#include "log/log.h"
#include "util/str.h"

namespace kestrel::nfq {

namespace {

constexpr std::size_t k_read_buffer = std::size_t{256} * 1024;

std::string errno_text(int code) {
  return std::strerror(code);
}

}  // namespace

Result<void> Nfq::handle_readable() {
  if (handle_ == nullptr) {
    return fail(Err::nfqueue, "nfqueue: handle is not open");
  }
  std::array<char, k_read_buffer> buffer{};
  const int socket = nfq_fd(handle_);

  unsigned consecutive_errors = 0;
  for (;;) {
    const ssize_t length = ::recv(socket, buffer.data(), buffer.size(), 0);
    if (length > 0) {
      if (nfq_handle_packet(handle_, buffer.data(), static_cast<int>(length)) < 0) {
        ++consecutive_errors;
        if (consecutive_errors == 1) {
          log_warn(log::Sub::nfq, log::Event::nfq_error,
                   "nfqueue: cannot parse a netlink message (truncated read?)",
                   {{"length", str::from_u64(static_cast<std::uint64_t>(length))}});
        }
        if (consecutive_errors > 64) {
          return fail(Err::nfqueue, "nfqueue: too many unparsable netlink messages");
        }
        continue;
      }
      consecutive_errors = 0;
      continue;
    }
    if (length == 0) {
      return {};
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      return {};
    }
    if (errno == EINTR) {
      continue;
    }
    return fail(Err::nfqueue, "nfqueue: recv failed: " + errno_text(errno));
  }
}

Result<void> probe(const cfg::Config& config) {
  nfq_handle* handle = nfq_open();
  if (handle == nullptr) {
    return fail(Err::nfqueue, "nfqueue: nfq_open failed");
  }

  const auto probe_one = [&](std::uint16_t number) -> Result<void> {
    nfq_q_handle* queue = nfq_create_queue(
        handle, number, [](nfq_q_handle*, nfgenmsg*, nfq_data*, void*) { return 0; }, nullptr);
    if (queue == nullptr) {
      return fail(Err::nfqueue,
                  "nfqueue: queue " + str::from_u64(number) + " is busy or unavailable");
    }
    nfq_destroy_queue(queue);
    return {};
  };

  auto result = probe_one(config.queues.out);
  if (result) {
    result = probe_one(config.queues.in);
  }
  nfq_close(handle);
  return result;
}

}  // namespace kestrel::nfq
