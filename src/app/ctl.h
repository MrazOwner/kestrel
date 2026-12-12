#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "util/result.h"

namespace kestrel::engine {
class Pipeline;
}
namespace kestrel::nfq {
class Nfq;
}
namespace kestrel::capture {
class Capture;
}

namespace kestrel::app {

struct CtlContext {
  const engine::Pipeline* pipeline{nullptr};
  const nfq::Nfq* queue{nullptr};
  const capture::Capture* capture{nullptr};
  std::uint64_t started_ms{0};
  std::string socket_path;
};

// Unix control socket path: KESTREL_SOCKET override, then XDG_RUNTIME_DIR,
// then /tmp/kestrel-<uid>.sock.
[[nodiscard]] std::string ctl_socket_path();
// Client side: may differ from the server path because the system service
// runs as the kestrel user and publishes its socket in /run/kestrel.
[[nodiscard]] std::string ctl_client_socket_path();

// Creates a non-blocking listening socket (0666 for local read clients).
[[nodiscard]] Result<int> ctl_listen(const std::string& path);

// Accepts and serves every pending client. Call when the listening fd is ready.
void ctl_serve(int listen_fd, const CtlContext& context);

// Client side used by `kestrel status` and `kestrel dump`.
[[nodiscard]] Result<std::string> ctl_request(const std::string& path, std::string_view command);

}  // namespace kestrel::app
