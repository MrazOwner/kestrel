#include "configs/cfg_model.h"

#include <array>

#include <optional>
#include <string>
#include <string_view>
#include "util/str.h"

namespace kestrel::cfg {

namespace {

constexpr std::array<std::string_view, 7> k_l7_names = {"any", "tls",  "http", "quic",
                                                        "udp", "stun", "rtp"};
constexpr std::array<std::string_view, 10> k_fooling_names = {
    "ttl",      "badsum",    "badseq", "md5sig",    "ipid",
    "hopbyhop", "hopbyhop2", "ts",     "datanoack", "badack"};
constexpr std::array<std::string_view, 19> k_step_names = {
    "split", "fake",        "disorder",   "ttl",      "drop",     "accept",     "ipfrag",
    "dup",   "seqovl",      "tlsrec",     "oob",      "tamper",   "quic-block", "wssize",
    "mss",   "quic-desync", "multisplit", "udp-fake", "udp-morph"};

}  // namespace

std::string_view to_string(L7 value) {
  return k_l7_names[static_cast<std::uint8_t>(value)];
}

std::string_view to_string(Fooling value) {
  return k_fooling_names[static_cast<std::uint8_t>(value)];
}

std::string_view to_string(StepKind value) {
  return k_step_names[static_cast<std::uint8_t>(value)];
}

std::optional<L7> parse_l7(std::string_view text) {
  const std::string lowered = str::to_lower(str::trim(text));
  for (std::size_t i = 0; i < k_l7_names.size(); ++i) {
    if (lowered == k_l7_names[i]) {
      return static_cast<L7>(i);
    }
  }
  return std::nullopt;
}

std::optional<Fooling> parse_fooling(std::string_view text) {
  const std::string lowered = str::to_lower(str::trim(text));
  for (std::size_t i = 0; i < k_fooling_names.size(); ++i) {
    if (lowered == k_fooling_names[i]) {
      return static_cast<Fooling>(i);
    }
  }
  return std::nullopt;
}

std::optional<StepKind> parse_step_kind(std::string_view text) {
  const std::string lowered = str::to_lower(str::trim(text));
  for (std::size_t i = 0; i < k_step_names.size(); ++i) {
    if (lowered == k_step_names[i]) {
      return static_cast<StepKind>(i);
    }
  }
  return std::nullopt;
}

}  // namespace kestrel::cfg
