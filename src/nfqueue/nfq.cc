#include "nfqueue/nfq.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/netfilter.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <string>
#include <utility>

#include "log/log.h"
#include "util/str.h"

namespace kestrel::nfq {

namespace {

constexpr std::size_t k_read_buffer = std::size_t{64} * 1024;
constexpr int k_receive_buffer = 4 * 1024 * 1024;

std::string errno_text(int code) {
  return std::strerror(code);
}

}  // namespace

Nfq::~Nfq() {
  release();
}

void Nfq::release() {
  if (egress_ != nullptr) {
    nfq_destroy_queue(egress_);
    egress_ = nullptr;
  }
  if (ingress_ != nullptr) {
    nfq_destroy_queue(ingress_);
    ingress_ = nullptr;
  }
  if (handle_ != nullptr) {
    nfq_close(handle_);
    handle_ = nullptr;
  }
}

Result<std::unique_ptr<Nfq>> Nfq::open(const cfg::Config& config, std::uint32_t queue_maxlen) {
  auto nfq = std::unique_ptr<Nfq>(new Nfq());
  nfq->handle_ = nfq_open();
  if (nfq->handle_ == nullptr) {
    return fail(Err::nfqueue,
                "nfqueue: nfq_open failed (is the nfnetlink_queue module available?)");
  }

  auto egress = nfq->bind_queue(&nfq->egress_, config.queues.out, queue_maxlen);
  if (!egress) {
    return std::unexpected(egress.error());
  }
  auto ingress = nfq->bind_queue(&nfq->ingress_, config.queues.in, queue_maxlen);
  if (!ingress) {
    return std::unexpected(ingress.error());
  }

  const int socket = nfq_fd(nfq->handle_);
  const int flags = ::fcntl(socket, F_GETFL, 0);
  if (flags >= 0) {
    const int nonblocking =
        static_cast<int>(static_cast<unsigned>(flags) | static_cast<unsigned>(O_NONBLOCK));
    ::fcntl(socket, F_SETFL, nonblocking);
  }
  const int receive_buffer = k_receive_buffer;
  if (::setsockopt(socket, SOL_SOCKET, SO_RCVBUF, &receive_buffer, sizeof(receive_buffer)) != 0) {
    log_warn(log::Sub::nfq, log::Event::nfq_ready,
             "nfqueue: cannot raise SO_RCVBUF: " + errno_text(errno));
  }

  return nfq;
}

Result<void> Nfq::bind_queue(nfq_q_handle** slot, std::uint16_t number, std::uint32_t maxlen) {
  nfq_q_handle* queue = nfq_create_queue(handle_, number, &Nfq::callback, this);
  if (queue == nullptr) {
    return fail(Err::nfqueue, "nfqueue: cannot bind queue " + str::from_u64(number) +
                                  " (busy? another nfqueue consumer?)");
  }
  *slot = queue;

  if (nfq_set_mode(queue, NFQNL_COPY_PACKET, 0xFFFF) < 0) {
    return fail(Err::nfqueue, "nfqueue: cannot set copy mode on queue " + str::from_u64(number) +
                                  ": " + errno_text(errno));
  }
  if (nfq_set_queue_maxlen(queue, maxlen) < 0) {
    return fail(Err::nfqueue, "nfqueue: cannot set maxlen on queue " + str::from_u64(number) +
                                  ": " + errno_text(errno));
  }
  const std::uint32_t flags = NFQA_CFG_F_FAIL_OPEN;
  if (nfq_set_queue_flags(queue, flags, flags) < 0) {
    log_warn(log::Sub::nfq, log::Event::nfq_ready,
             "nfqueue: FAIL_OPEN is not available on queue " + str::from_u64(number) + ": " +
                 errno_text(errno));
  }

  log_info(
      log::Sub::nfq, log::Event::nfq_ready, "queue bound",
      {{"queue", str::from_u64(number)}, {"maxlen", str::from_u64(maxlen)}, {"fail_open", "true"}});
  return {};
}

int Nfq::fd() const {
  return handle_ == nullptr ? -1 : nfq_fd(handle_);
}

int Nfq::callback(nfq_q_handle* queue, nfgenmsg* /*message*/, nfq_data* data, void* user) {
  static_cast<Nfq*>(user)->on_packet(queue, data);
  return 0;
}

void Nfq::on_packet(nfq_q_handle* queue, nfq_data* data) {
  nfqnl_msg_packet_hdr* header = nfq_get_msg_packet_hdr(data);
  if (header == nullptr) {
    return;
  }
  const std::uint32_t id = ntohl(header->packet_id);

  unsigned char* payload = nullptr;
  const int payload_length = nfq_get_payload(data, &payload);
  (void)payload;
  (void)payload_length;

  if (queue == egress_) {
    ++stats_.egress_seen;
  } else {
    ++stats_.ingress_seen;
  }
  ++stats_.accepted;

  // Phase 1: pure pass-through. The engine decides verdicts from phase 3 on.
  nfq_set_verdict(queue, id, NF_ACCEPT, 0, nullptr);
}

Result<void> Nfq::handle_readable() {
  if (handle_ == nullptr) {
    return fail(Err::nfqueue, "nfqueue: handle is not open");
  }
  std::array<char, k_read_buffer> buffer{};
  const int socket = nfq_fd(handle_);

  for (;;) {
    const ssize_t length = ::recv(socket, buffer.data(), buffer.size(), 0);
    if (length > 0) {
      if (nfq_handle_packet(handle_, buffer.data(), static_cast<int>(length)) < 0) {
        return fail(Err::nfqueue, "nfqueue: failed to parse a netlink message");
      }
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
