#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace kestrel::desync {

inline constexpr std::uint8_t k_tcp_option_md5 = 19;
inline constexpr std::size_t k_md5_option_len = 18;

// Builds a TCP MD5 option (kind 19) with a random digest. A TCP stack that does
// not have the key silently drops segments carrying this option, which gives us
// a server-drop layer independent of the hop limit.
[[nodiscard]] std::array<std::uint8_t, k_md5_option_len> build_md5_option();

}  // namespace kestrel::desync
