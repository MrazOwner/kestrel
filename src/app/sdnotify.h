#pragma once

#include <string_view>

namespace kestrel::app {

// Minimal sd_notify client: no libsystemd dependency. Every call is a no-op
// when NOTIFY_SOCKET is not set, so the daemon works the same under any init
// system or when started in a terminal.
[[nodiscard]] bool notify_available();
void notify_ready();
void notify_watchdog();
void notify_stopping();
void notify_status(std::string_view status);

}  // namespace kestrel::app
