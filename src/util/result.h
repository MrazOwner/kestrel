#pragma once

#include <cstdint>
#include <expected>
#include <string>
#include <utility>

namespace kestrel {

// Exit codes are part of the CLI contract (docs/architecture.md §11).
enum class Err : std::uint8_t {
  ok = 0,
  usage = 1,
  config = 1,
  caps = 2,
  nft = 3,
  nfqueue = 4,
  selftest = 5,
  io = 1,
  runtime = 75,
};

struct Error {
  Err code{Err::runtime};
  std::string message;
};

template <class T>
using Result = std::expected<T, Error>;

template <class T>
using Failure = std::unexpected<T>;

[[nodiscard]] inline int exit_code(Err code) {
  return static_cast<int>(code);
}

[[nodiscard]] inline std::unexpected<Error> fail(Err code, std::string message) {
  return std::unexpected(Error{code, std::move(message)});
}

}  // namespace kestrel
