#include "desync/desync_md5.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include "util/rand.h"

namespace kestrel::desync {

std::array<std::uint8_t, k_md5_option_len> build_md5_option() {
  std::array<std::uint8_t, k_md5_option_len> option{};
  option[0] = k_tcp_option_md5;
  option[1] = static_cast<std::uint8_t>(k_md5_option_len);
  rand::fill(std::span<std::uint8_t>(option.data() + 2, k_md5_option_len - 2));
  return option;
}

}  // namespace kestrel::desync
