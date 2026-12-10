#include "configs/cfg_compile.h"

#include <string>

#include "configs/cfg_dump.h"
#include "util/str.h"

namespace kestrel::cfg {

namespace {

bool valid_table_name(std::string_view name) {
  if (name.empty() || name.size() > 31) {
    return false;
  }
  for (const char symbol : name) {
    const bool ok =
        (symbol >= 'a' && symbol <= 'z') || (symbol >= '0' && symbol <= '9') || symbol == '_';
    if (!ok) {
      return false;
    }
  }
  return true;
}

std::string path(std::string_view prefix, std::size_t index, std::string_view suffix = {}) {
  std::string out(prefix);
  out.push_back('[');
  out.append(str::from_u64(index));
  out.push_back(']');
  out.append(suffix);
  return out;
}

Result<bool> validate(const Config& config) {
  if (config.schema_version != k_schema_version) {
    return fail(Err::config, "schema_version: expected " + str::from_u64(k_schema_version) +
                                 ", got " + str::from_u64(config.schema_version));
  }
  if (!valid_table_name(config.table)) {
    return fail(Err::config, "table: expected [a-z0-9_]{1,31}, got \"" + config.table + "\"");
  }
  if (config.fake_ttl < 1 || config.fake_ttl > 32) {
    return fail(Err::config, "fake_ttl: expected 1..32, got " + str::from_u64(config.fake_ttl));
  }
  if (config.queues.out == config.queues.in) {
    return fail(Err::config,
                "queue_out/queue_in: must differ, both are " + str::from_u64(config.queues.out));
  }
  if (config.strategies.empty()) {
    return fail(Err::config, "strategies: at least one strategy is required");
  }

  for (std::size_t s = 0; s < config.strategies.size(); ++s) {
    const Strategy& strategy = config.strategies[s];
    if (strategy.name.empty()) {
      return fail(Err::config, path("strategies", s, ".name") + ": must not be empty");
    }
    for (std::size_t other = 0; other < s; ++other) {
      if (config.strategies[other].name == strategy.name) {
        return fail(Err::config,
                    path("strategies", s, ".name") + ": duplicate name \"" + strategy.name + "\"");
      }
    }
    for (std::size_t p = 0; p < strategy.dports.size(); ++p) {
      if (strategy.dports[p] == 0) {
        return fail(Err::config, path("strategies", s, ".dports") + ": port 0 is not valid");
      }
    }
    for (std::size_t h = 0; h < strategy.hosts.size(); ++h) {
      const std::string& host = strategy.hosts[h];
      const std::string where = path(path("strategies", s, ".hosts"), h);
      if (host.empty()) {
        return fail(Err::config, where + ": must not be empty");
      }
      if (host.size() > 255) {
        return fail(Err::config, where + ": longer than 255 characters");
      }
      for (const char symbol : host) {
        if (symbol == ' ' || symbol == '\t') {
          return fail(Err::config, where + ": whitespace is not allowed");
        }
      }
    }
    if (strategy.steps.empty()) {
      return fail(Err::config, path("strategies", s, ".steps") + ": must not be empty");
    }

    for (std::size_t i = 0; i < strategy.steps.size(); ++i) {
      const Step& step = strategy.steps[i];
      const std::string base = path("strategies", s, ".steps");
      const std::string where = path(base, i);
      const std::string kind = std::string(to_string(step.kind));

      const bool needs_position = step.kind == StepKind::split || step.kind == StepKind::disorder ||
                                  step.kind == StepKind::ipfrag;
      if (needs_position && step.at.empty()) {
        return fail(Err::config, where + ".at: required for '" + kind + "'");
      }
      if (!needs_position && !step.at.empty()) {
        return fail(Err::config, where + ".at: not used by '" + kind + "'");
      }
      if (step.kind == StepKind::seqovl && (step.overlap == 0 || step.overlap > 1024)) {
        return fail(Err::config, where + ".overlap: expected 1..1024 for 'seqovl', got " +
                                     str::from_u64(step.overlap));
      }
      if (step.kind == StepKind::seqovl && !step.pattern.empty() &&
          !str::parse_hex(step.pattern).has_value()) {
        return fail(Err::config, where + ".pattern: invalid hex string");
      }
      if (step.repeats > 16) {
        return fail(Err::config,
                    where + ".repeats: expected 0..16, got " + str::from_u64(step.repeats));
      }
      if (step.kind == StepKind::fake || step.kind == StepKind::ttl) {
        if (step.fake_ttl > 32) {
          return fail(Err::config, where + ".fake_ttl: expected 0..32 (0 = inherit), got " +
                                       str::from_u64(step.fake_ttl));
        }
      }
      if ((step.kind == StepKind::drop || step.kind == StepKind::accept) &&
          i + 1 != strategy.steps.size()) {
        return fail(Err::config, where + ": '" + kind + "' may only be the last step");
      }
    }
  }

  return true;
}

}  // namespace

std::uint64_t hash_bytes(std::string_view data) {
  // FNV-1a, 64 bit: stable across runs and platforms.
  std::uint64_t hash = 1469598103934665603ULL;
  for (const char symbol : data) {
    hash ^= static_cast<unsigned char>(symbol);
    hash *= 1099511628211ULL;
  }
  return hash;
}

Result<CompiledConfig> compile(const Config& config) {
  const auto validation = validate(config);
  if (!validation) {
    return std::unexpected(validation.error());
  }

  CompiledConfig compiled;
  compiled.cfg = config;
  compiled.hash = hash_bytes(dump_text(config));
  return compiled;
}

}  // namespace kestrel::cfg
