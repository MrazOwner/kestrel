#include "nfqueue/raw_emit.h"

#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string>
#include <utility>

#include "util/str.h"

namespace kestrel::nfq {

namespace {

constexpr int k_ipv4_min_length = 20;
constexpr int k_ipv6_min_length = 40;

std::string errno_text(int code) {
  return std::strerror(code);
}

}  // namespace

RawEmitter::~RawEmitter() {
  release();
}

RawEmitter::RawEmitter(RawEmitter&& other) noexcept
    : v4_(std::exchange(other.v4_, -1)), v6_(std::exchange(other.v6_, -1)) {}

RawEmitter& RawEmitter::operator=(RawEmitter&& other) noexcept {
  if (this != &other) {
    release();
    v4_ = std::exchange(other.v4_, -1);
    v6_ = std::exchange(other.v6_, -1);
  }
  return *this;
}

void RawEmitter::release() {
  if (v4_ >= 0) {
    ::close(v4_);
    v4_ = -1;
  }
  if (v6_ >= 0) {
    ::close(v6_);
    v6_ = -1;
  }
}

Result<RawEmitter> RawEmitter::open(std::uint32_t mark) {
  RawEmitter emitter;

  emitter.v4_ = ::socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
  if (emitter.v4_ < 0) {
    return fail(Err::caps, std::string("raw socket (IPv4) failed: ") + errno_text(errno) +
                               " (CAP_NET_RAW required)");
  }
  const int one = 1;
  if (::setsockopt(emitter.v4_, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) != 0) {
    return fail(Err::caps, std::string("IP_HDRINCL failed: ") + errno_text(errno));
  }
  if (::setsockopt(emitter.v4_, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) != 0) {
    return fail(Err::caps,
                std::string("SO_MARK failed: ") + errno_text(errno) + " (CAP_NET_ADMIN required)");
  }

  emitter.v6_ = ::socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
  if (emitter.v6_ < 0) {
    return fail(Err::caps, std::string("raw socket (IPv6) failed: ") + errno_text(errno));
  }
  if (::setsockopt(emitter.v6_, IPPROTO_IPV6, IPV6_HDRINCL, &one, sizeof(one)) != 0) {
    return fail(Err::caps, std::string("IPV6_HDRINCL failed: ") + errno_text(errno));
  }
  if (::setsockopt(emitter.v6_, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) != 0) {
    return fail(Err::caps, std::string("SO_MARK failed: ") + errno_text(errno));
  }

  return emitter;
}

Result<void> RawEmitter::bind_egress(unsigned ifindex) {
  char name[IF_NAMESIZE] = {};
  if (::if_indextoname(ifindex, name) == nullptr) {
    return fail(Err::runtime, "interface index " + str::from_u64(ifindex) + " does not exist");
  }
  for (const int socket : {v4_, v6_}) {
    if (socket < 0) {
      continue;
    }
    if (::setsockopt(socket, SOL_SOCKET, SO_BINDTODEVICE, name,
                     static_cast<socklen_t>(std::strlen(name))) != 0) {
      return fail(Err::caps, std::string("SO_BINDTODEVICE failed: ") + errno_text(errno));
    }
  }
  return {};
}

Result<void> RawEmitter::send(IpFamily family, std::span<const std::uint8_t> packet) {
  return family == IpFamily::v4 ? send_v4(packet) : send_v6(packet);
}

Result<void> RawEmitter::send_v4(std::span<const std::uint8_t> packet) {
  if (v4_ < 0) {
    return fail(Err::runtime, "IPv4 raw socket is not open");
  }
  if (packet.size() < static_cast<std::size_t>(k_ipv4_min_length)) {
    return fail(Err::runtime, "IPv4 packet is shorter than the header");
  }

  sockaddr_in destination{};
  destination.sin_family = AF_INET;
  std::memcpy(&destination.sin_addr, packet.data() + 16, 4);

  const ssize_t sent =
      ::sendto(v4_, packet.data(), packet.size(), MSG_NOSIGNAL,
               reinterpret_cast<const sockaddr*>(&destination), sizeof(destination));
  if (sent < 0) {
    if (errno == EMSGSIZE) {
      return fail(Err::runtime, "IPv4 packet exceeds the egress MTU; fragment before sending");
    }
    return fail(Err::runtime, std::string("sendto (IPv4) failed: ") + errno_text(errno));
  }
  return {};
}

Result<void> RawEmitter::send_v6(std::span<const std::uint8_t> packet) {
  if (v6_ < 0) {
    return fail(Err::runtime, "IPv6 raw socket is not open");
  }
  if (packet.size() < static_cast<std::size_t>(k_ipv6_min_length)) {
    return fail(Err::runtime, "IPv6 packet is shorter than the header");
  }

  sockaddr_in6 destination{};
  destination.sin6_family = AF_INET6;
  std::memcpy(&destination.sin6_addr, packet.data() + 24, 16);

  const ssize_t sent =
      ::sendto(v6_, packet.data(), packet.size(), MSG_NOSIGNAL,
               reinterpret_cast<const sockaddr*>(&destination), sizeof(destination));
  if (sent < 0) {
    if (errno == EMSGSIZE) {
      return fail(Err::runtime, "IPv6 packet exceeds the egress MTU; fragment before sending");
    }
    return fail(Err::runtime, std::string("sendto (IPv6) failed: ") + errno_text(errno));
  }
  return {};
}

}  // namespace kestrel::nfq
