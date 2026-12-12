// Test-only QUIC client: sends one crypto-valid Initial with the requested SNI
// and waits briefly for a reply. Used to exercise the QUIC DPI scenarios.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#include "quic/quic_crypto.h"

int main(int argc, char** argv) {
  std::string host = "10.99.0.2";
  int port = 443;
  std::string sni = "www.youtube.com";
  int timeout_ms = 400;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg = argv[i];
    const auto next = [&]() -> std::string { return (i + 1 < argc) ? argv[++i] : ""; };
    if (arg == "--host") {
      host = next();
    } else if (arg == "--port") {
      port = std::stoi(next());
    } else if (arg == "--sni") {
      sni = next();
    } else if (arg == "--timeout-ms") {
      timeout_ms = std::stoi(next());
    }
  }
  const auto datagram = kestrel::quic::build_fake_initial(sni);
  if (!datagram.has_value()) {
    std::fprintf(stderr, "probe: cannot build Initial: %s\n", datagram.error().message.c_str());
    return 2;
  }
  const int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    std::perror("probe: socket");
    return 2;
  }
  sockaddr_in destination{};
  destination.sin_family = AF_INET;
  destination.sin_port = htons(static_cast<std::uint16_t>(port));
  inet_pton(AF_INET, host.c_str(), &destination.sin_addr);
  const auto sent = sendto(fd, datagram->data(), datagram->size(), 0,
                           reinterpret_cast<const sockaddr*>(&destination), sizeof(destination));
  if (sent < 0) {
    std::perror("probe: sendto");
    close(fd);
    return 2;
  }
  std::printf("sent size=%zu sni=%s\n", datagram->size(), sni.c_str());
  timeval timeout{};
  timeout.tv_usec = static_cast<__suseconds_t>(static_cast<long>(timeout_ms) * 1000);
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  std::uint8_t reply[2048];
  const ssize_t got = recv(fd, reply, sizeof(reply), 0);
  std::printf(got > 0 ? "reply size=%zd\n" : "no reply\n", got);
  close(fd);
  return 0;
}
