#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "log/log.h"
#include "log/log_level.h"

namespace kestrel::cfg {

// Version of the configuration contract. Bumping it requires an ADR and a
// migration path: old configs must keep working or fail with a clear message.
inline constexpr std::uint32_t k_schema_version = 1;

// Fields are append-only. Renaming a field is a breaking change.
enum class L7 : std::uint8_t { any = 0, tls = 1, http = 2 };

enum class Fooling : std::uint8_t {
  ttl = 0,
  badsum = 1,
  badseq = 2,
  md5sig = 3,
  ipid = 4,
  hopbyhop = 5,
  hopbyhop2 = 6,
};

enum class StepKind : std::uint8_t {
  split = 0,
  fake = 1,
  disorder = 2,
  ttl = 3,
  drop = 4,
  accept = 5,
  ipfrag = 6,
  dup = 7,
  seqovl = 8,
};

struct Step {
  StepKind kind{StepKind::split};
  // Position specifier, e.g. "sni+0", "abs:12". Required for split/disorder.
  std::string at;
  // Hop limit used by fake/ttl steps.
  std::uint8_t fake_ttl{8};
  // 'seqovl': number of overlapping prefix bytes; 'fake'/'dup': copy count.
  // Zero means the technique default (1 fake copy, 2 dup copies).
  std::uint16_t overlap{0};
  std::uint8_t repeats{0};
  // 'seqovl': prefix payload as hex ("00ff..."); empty means zero-filled.
  std::string pattern;
  // Protection layers requested for the fake packet.
  std::vector<Fooling> fool;
};

struct Strategy {
  std::string name;
  std::vector<std::uint16_t> dports;
  L7 l7{L7::any};
  // Host patterns: exact or parent-domain match ("example.com" also matches
  // "cdn.example.com"). Empty means "any host".
  std::vector<std::string> hosts;
  std::vector<Step> steps;
};

struct QueueCfg {
  std::uint16_t out{0};
  std::uint16_t in{1};
};

struct Config {
  std::uint32_t schema_version{k_schema_version};
  std::string table{"kestrel"};
  QueueCfg queues{};
  bool fail_open{true};
  std::uint8_t fake_ttl{8};
  log::Level log_level{log::Level::info};
  log::Format log_format{log::Format::pretty};
  std::vector<Strategy> strategies;
};

[[nodiscard]] std::string_view to_string(L7 value);
[[nodiscard]] std::string_view to_string(Fooling value);
[[nodiscard]] std::string_view to_string(StepKind value);

[[nodiscard]] std::optional<L7> parse_l7(std::string_view text);
[[nodiscard]] std::optional<Fooling> parse_fooling(std::string_view text);
[[nodiscard]] std::optional<StepKind> parse_step_kind(std::string_view text);

}  // namespace kestrel::cfg
