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
#include <string_view>
#include <utility>

#include "log/log.h"
#include "packets/pkt.h"
#include "util/str.h"

namespace kestrel::nfq {

namespace {

// A GSO super-packet can be up to 64 KiB of payload; the netlink message
// adds attributes on top, so the read buffer must be comfortably larger.
constexpr std::size_t k_read_buffer = std::size_t{256} * 1024;
constexpr int k_receive_buffer = 4 * 1024 * 1024;
constexpr std::size_t k_max_held = 8192;

std::string errno_text(int code) {
  return std::strerror(code);
}

std::string_view proto_text(std::uint8_t protocol) {
  if (protocol == 6) {
    return "tcp";
  }
  if (protocol == 17) {
    return "udp";
  }
  return "other";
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

Result<std::unique_ptr<Nfq>> Nfq::open(const cfg::Config& config, std::uint32_t queue_maxlen,
                                       Decider decider, void* user) {
  auto nfq = std::unique_ptr<Nfq>(new Nfq());
  nfq->decider_ = decider;
  nfq->user_ = user;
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

  nfq->trace_enabled_ = log::logger().enabled(log::Level::trace);
  nfq->trace_remaining_ = nfq->trace_enabled_ ? 10u : 0u;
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
  const bool from_egress = queue == egress_;
  if (from_egress) {
    ++stats_.egress_seen;
  } else {
    ++stats_.ingress_seen;
  }

  if (payload_length <= 0) {
    verdict_accept(queue, id);
    return;
  }

  const auto parsed =
      pkt::parse(std::span<const std::uint8_t>(payload, static_cast<std::size_t>(payload_length)));
  if (!parsed) {
    if (parsed.error().message.find("exceeds the captured buffer") != std::string::npos) {
      // nfqueue cannot copy a whole ~64 KiB GSO aggregate: the netlink payload
      // is a few bytes short. This affects only bulk data, never the first
      // packets we desync, so it is counted separately from malformed traffic.
      ++stats_.truncated;
      if (stats_.truncated <= 3) {
        log_debug(log::Sub::pkt, log::Event::packet_trace,
                  "truncated GSO aggregate passed through: " + parsed.error().message);
      }
    } else {
      ++stats_.malformed;
      if (stats_.malformed <= 3) {
        log_debug(log::Sub::pkt, log::Event::packet_trace,
                  "cannot parse a queued packet: " + parsed.error().message);
      }
    }
    verdict_accept(queue, id);
    return;
  }
  ++stats_.parsed;

  if (trace_remaining_ > 0) {
    --trace_remaining_;
    const std::uint32_t skb_info = nfq_get_skbinfo(data);
    const std::string version_text = parsed->version == pkt::IpVersion::v4 ? "v4" : "v6";
    const std::string proto_field(proto_text(parsed->protocol));
    log_trace(log::Sub::pkt, log::Event::packet_trace, "queued packet",
              {{"dir", std::string(from_egress ? "out" : "in")},
               {"len", str::from_u64(static_cast<std::uint64_t>(payload_length))},
               {"version", version_text},
               {"proto", proto_field},
               {"payload_len", str::from_u64(parsed->payload_len)},
               {"gso", std::string((skb_info & NFQA_SKB_GSO) != 0 ? "1" : "0")},
               {"csum_partial", std::string((skb_info & NFQA_SKB_CSUMNOTREADY) != 0 ? "1" : "0")}});
  }

  const Verdict verdict =
      decider_ != nullptr ? decider_(user_, *parsed, id, from_egress) : Verdict::accept;

  switch (verdict) {
    case Verdict::accept:
      verdict_accept(queue, id);
      return;
    case Verdict::drop:
      nfq_set_verdict(queue, id, NF_DROP, 0, nullptr);
      ++stats_.dropped;
      return;
    case Verdict::hold:
      if (held_.size() >= k_max_held) {
        if (!hold_overflow_warned_) {
          hold_overflow_warned_ = true;
          log_warn(log::Sub::nfq, log::Event::nfq_error,
                   "too many held packets, accepting new ones",
                   {{"limit", str::from_u64(k_max_held)}});
        }
        verdict_accept(queue, id);
        return;
      }
      held_.emplace(id, queue);
      ++stats_.held;
      log_trace(log::Sub::nfq, log::Event::packet_trace, "holding nfqueue packet",
                {{"id", str::from_u64(id)}});
      return;
  }
}

void Nfq::verdict_accept(nfq_q_handle* queue, std::uint32_t id) {
  nfq_set_verdict(queue, id, NF_ACCEPT, 0, nullptr);
  ++stats_.accepted;
}

Result<void> Nfq::accept(std::uint32_t id) {
  const auto position = held_.find(id);
  if (position == held_.end()) {
    return fail(Err::runtime, "nfqueue: unknown held packet id " + str::from_u64(id));
  }
  verdict_accept(position->second, id);
  held_.erase(position);
  log_trace(log::Sub::nfq, log::Event::packet_trace, "accepted held packet",
            {{"id", str::from_u64(id)}});
  return {};
}

Result<void> Nfq::drop(std::uint32_t id) {
  const auto position = held_.find(id);
  if (position == held_.end()) {
    return fail(Err::runtime, "nfqueue: unknown held packet id " + str::from_u64(id));
  }
  nfq_set_verdict(position->second, id, NF_DROP, 0, nullptr);
  ++stats_.dropped;
  held_.erase(position);
  log_trace(log::Sub::nfq, log::Event::packet_trace, "dropped held packet",
            {{"id", str::from_u64(id)}});
  return {};
}

void Nfq::release_all() {
  for (const auto& [id, queue] : held_) {
    nfq_set_verdict(queue, id, NF_ACCEPT, 0, nullptr);
    ++stats_.accepted;
  }
  held_.clear();
}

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
