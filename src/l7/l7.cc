#include "l7/l7.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <span>
#include "util/str.h"

namespace kestrel::l7 {

namespace {

bool starts_with_ci(std::string_view text, std::string_view prefix) {
  if (text.size() < prefix.size()) {
    return false;
  }
  return str::iequals(text.substr(0, prefix.size()), prefix);
}

std::string_view as_view(std::span<const std::uint8_t> data) {
  return {reinterpret_cast<const char*>(data.data()), data.size()};
}

bool is_http_method(std::string_view payload) {
  return starts_with_ci(payload, "GET ") || starts_with_ci(payload, "POST ") ||
         starts_with_ci(payload, "HEAD ") || starts_with_ci(payload, "PUT ") ||
         starts_with_ci(payload, "DELETE ") || starts_with_ci(payload, "OPTIONS ") ||
         starts_with_ci(payload, "CONNECT ");
}

}  // namespace

Proto classify(std::span<const std::uint8_t> payload) {
  if (looks_like_tls_handshake(payload)) {
    return Proto::tls;
  }
  if (!payload.empty() && is_http_method(as_view(payload))) {
    return Proto::http;
  }
  return Proto::unknown;
}

bool looks_like_tls_handshake(std::span<const std::uint8_t> payload) {
  return payload.size() >= 5 && payload[0] == 22 && payload[1] == 3;
}

}  // namespace kestrel::l7
