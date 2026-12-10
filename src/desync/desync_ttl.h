#pragma once

#include <cstdint>

namespace kestrel::desync {

// Resolves the fake hop limit: 0 means "inherit the global default"; the result
// is always clamped into 1..32 so a fake can neither loop nor outlive a short
// path by accident.
[[nodiscard]] std::uint8_t resolve_fake_ttl(std::uint8_t requested, std::uint8_t fallback);

}  // namespace kestrel::desync
