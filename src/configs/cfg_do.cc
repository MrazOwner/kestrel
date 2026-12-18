#include "configs/cfg_do.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <utility>
#include "util/str.h"

namespace kestrel::cfg {

namespace {

constexpr std::size_t k_max_steps = 16;

struct Cursor {
  std::string_view text;
  std::size_t pos{0};

  [[nodiscard]] bool done() const {
    return pos >= text.size();
  }
  [[nodiscard]] char peek() const {
    return done() ? '\0' : text[pos];
  }

  void skip_space() {
    while (!done() && (text[pos] == ' ' || text[pos] == '\t')) {
      ++pos;
    }
  }

  [[nodiscard]] bool consume(std::string_view token) {
    if (text.substr(pos, token.size()) == token) {
      pos += token.size();
      return true;
    }
    return false;
  }

  [[nodiscard]] std::string_view identifier() {
    const std::size_t start = pos;
    while (!done()) {
      const char symbol = text[pos];
      const bool valid = (symbol >= 'a' && symbol <= 'z') || (symbol >= 'A' && symbol <= 'Z') ||
                         (symbol >= '0' && symbol <= '9') || symbol == '_';
      if (!valid) {
        break;
      }
      ++pos;
    }
    return text.substr(start, pos - start);
  }

  // Step names may contain '-' ("quic-block").
  [[nodiscard]] std::string_view step_name() {
    const std::size_t start = pos;
    while (!done()) {
      const char symbol = text[pos];
      const bool valid = (symbol >= 'a' && symbol <= 'z') || (symbol >= 'A' && symbol <= 'Z') ||
                         (symbol >= '0' && symbol <= '9') || symbol == '_' || symbol == '-';
      if (!valid) {
        break;
      }
      ++pos;
    }
    return text.substr(start, pos - start);
  }

  [[nodiscard]] std::string_view bare_value() {
    const std::size_t start = pos;
    while (!done()) {
      const char symbol = text[pos];
      if (symbol == ',' || symbol == ')' || symbol == '(' || symbol == ' ' || symbol == '\t') {
        break;
      }
      ++pos;
    }
    return text.substr(start, pos - start);
  }

  [[nodiscard]] Result<std::string> string_value(DoError& error) {
    if (peek() == '\'' || peek() == '"') {
      const char quote = peek();
      ++pos;
      std::string value;
      while (!done() && peek() != quote) {
        if (peek() == '\\' && pos + 1 < text.size()) {
          ++pos;
          value.push_back(text[pos]);
          ++pos;
          continue;
        }
        value.push_back(text[pos]);
        ++pos;
      }
      if (done()) {
        error = DoError{pos, "unterminated string"};
        return fail(Err::config, error.message);
      }
      ++pos;  // closing quote
      return value;
    }
    const std::string_view bare = bare_value();
    if (bare.empty()) {
      error = DoError{pos, "expected a value"};
      return fail(Err::config, error.message);
    }
    return std::string(bare);
  }
};

Result<std::uint32_t> parse_number(std::string_view token, DoError& error, std::size_t offset) {
  const auto value = str::parse_u64(token);
  if (!value.has_value()) {
    error = DoError{offset, "expected a number, got '" + std::string(token) + "'"};
    return fail(Err::config, error.message);
  }
  if (*value > 65535) {
    error = DoError{offset, "number out of range: " + std::string(token)};
    return fail(Err::config, error.message);
  }
  return static_cast<std::uint32_t>(*value);
}

Result<std::pair<std::uint32_t, std::uint32_t>> parse_range(std::string_view text,
                                                            std::uint32_t low, std::uint32_t high,
                                                            std::size_t offset, DoError& error) {
  const std::string_view value = str::trim(text);
  const std::size_t dots = value.find("..");
  if (dots == std::string_view::npos) {
    const auto single = parse_number(value, error, offset);
    if (!single) {
      return std::unexpected(single.error());
    }
    if (*single < low || *single > high) {
      error = DoError{offset, "value out of range: " + std::string(value)};
      return fail(Err::config, error.message);
    }
    return std::make_pair(*single, *single);
  }
  const std::string_view first = value.substr(0, dots);
  const std::string_view second = value.substr(dots + 2);
  const auto low_value = parse_number(first, error, offset);
  if (!low_value) {
    return std::unexpected(low_value.error());
  }
  const auto high_value = parse_number(second, error, offset);
  if (!high_value) {
    return std::unexpected(high_value.error());
  }
  if (*low_value < low || *high_value > high || *low_value > *high_value) {
    error = DoError{offset, "range out of bounds: " + std::string(value)};
    return fail(Err::config, error.message);
  }
  return std::make_pair(*low_value, *high_value);
}

std::optional<std::vector<std::pair<std::uint16_t, std::uint16_t>>> parse_mutate_ranges_impl(
    std::string_view text) {
  std::vector<std::pair<std::uint16_t, std::uint16_t>> ranges;
  std::size_t position = 0;
  while (position <= text.size()) {
    const std::size_t comma = text.find(',', position);
    const std::string_view token = str::trim(text.substr(
        position, comma == std::string_view::npos ? std::string_view::npos : comma - position));
    if (!token.empty()) {
      const std::size_t colon = token.find(':');
      if (colon == std::string_view::npos) {
        return std::nullopt;
      }
      const auto offset = str::parse_u64(str::trim(token.substr(0, colon)));
      const auto length = str::parse_u64(str::trim(token.substr(colon + 1)));
      if (!offset.has_value() || !length.has_value() || *offset > 65535 || *length == 0 ||
          *length > 4096) {
        return std::nullopt;
      }
      ranges.emplace_back(static_cast<std::uint16_t>(*offset), static_cast<std::uint16_t>(*length));
    }
    if (comma == std::string_view::npos) {
      break;
    }
    position = comma + 1;
  }
  if (ranges.empty()) {
    return std::nullopt;
  }
  return ranges;
}

std::optional<std::uint32_t> parse_duration_ms_impl(std::string_view text) {
  const std::string_view value = str::trim(text);
  if (value.empty()) {
    return std::nullopt;
  }
  std::uint64_t multiplier = 1000;
  std::string_view number = value;
  if (value.size() > 2 && value.substr(value.size() - 2) == "ms") {
    multiplier = 1;
    number = value.substr(0, value.size() - 2);
  } else if (value.size() > 1 && value.back() == 's') {
    multiplier = 1000;
    number = value.substr(0, value.size() - 1);
  } else if (value.size() > 1 && value.back() == 'm') {
    multiplier = 60'000;
    number = value.substr(0, value.size() - 1);
  }
  const auto parsed = str::parse_u64(str::trim(number));
  if (!parsed.has_value() || *parsed == 0) {
    return std::nullopt;
  }
  const std::uint64_t ms = *parsed * multiplier;
  if (ms > 3'600'000) {
    return std::nullopt;
  }
  return static_cast<std::uint32_t>(ms);
}

Result<std::uint16_t> parse_flags(std::string_view value, std::size_t offset, DoError& error) {
  std::uint16_t flags = 0;
  std::size_t position = 0;
  while (position <= value.size()) {
    const std::size_t plus = value.find('+', position);
    const std::string_view token = value.substr(
        position, plus == std::string_view::npos ? std::string_view::npos : plus - position);
    std::uint16_t bit = 0;
    if (token == "fin") {
      bit = 0x001;
    } else if (token == "syn") {
      bit = 0x002;
    } else if (token == "rst") {
      bit = 0x004;
    } else if (token == "psh") {
      bit = 0x008;
    } else if (token == "ack") {
      bit = 0x010;
    } else if (token == "urg") {
      bit = 0x020;
    } else if (token == "ece") {
      bit = 0x040;
    } else if (token == "cwr") {
      bit = 0x080;
    } else {
      error = DoError{offset + position, "unknown TCP flag '" + std::string(token) + "'"};
      return fail(Err::config, error.message);
    }
    flags = static_cast<std::uint16_t>(flags | bit);
    if (plus == std::string_view::npos) {
      break;
    }
    position = plus + 1;
  }
  return flags;
}

Result<void> parse_step_argument(Cursor& cursor, Step& step, DoError& error) {
  const std::size_t key_offset = cursor.pos;
  const std::string_view key = cursor.identifier();
  if (key.empty()) {
    error = DoError{cursor.pos, "expected an argument name or value"};
    return fail(Err::config, error.message);
  }
  if (cursor.consume("=")) {
    cursor.skip_space();
    const std::size_t value_offset = cursor.pos;
    if (key == "fool") {
      std::vector<Fooling> layers;
      for (;;) {
        cursor.skip_space();
        const std::size_t offset = cursor.pos;
        const std::string_view token = cursor.identifier();
        if (token.empty()) {
          error = DoError{cursor.pos, "expected a fooling name"};
          return fail(Err::config, error.message);
        }
        const auto parsed = cfg::parse_fooling(token);
        if (!parsed.has_value()) {
          error = DoError{offset, "unknown fooling '" + std::string(token) + "'"};
          return fail(Err::config, error.message);
        }
        layers.push_back(*parsed);
        cursor.skip_space();
        if (!cursor.consume("+")) {
          break;
        }
      }
      step.fool = std::move(layers);
      return {};
    }
    auto value = cursor.string_value(error);
    if (!value) {
      return std::unexpected(value.error());
    }
    if (key == "at") {
      step.at = *value;
    } else if (key == "ttl" || key == "fake_ttl") {
      if (step.kind == StepKind::udp_morph) {
        const auto range = parse_range(*value, 1, 32, value_offset, error);
        if (!range) {
          return std::unexpected(range.error());
        }
        step.ttl_min = static_cast<std::uint8_t>(range->first);
        step.ttl_max = static_cast<std::uint8_t>(range->second);
      } else {
        const auto number = parse_number(*value, error, value_offset);
        if (!number) {
          return std::unexpected(number.error());
        }
        if (*number > 32) {
          error = DoError{value_offset, "ttl must be 0..32"};
          return fail(Err::config, error.message);
        }
        step.fake_ttl = static_cast<std::uint8_t>(*number);
      }
    } else if (key == "pool") {
      if (*value == "false" || value->empty()) {
        error = DoError{value_offset, "pool: expected a blob_pool name"};
        return fail(Err::config, error.message);
      }
      step.pool = *value;
    } else if (key == "mode") {
      if (*value == "random") {
        step.morph_mode = UdpMorphMode::random;
      } else if (*value == "sequence") {
        step.morph_mode = UdpMorphMode::sequence;
      } else if (*value == "weighted") {
        step.morph_mode = UdpMorphMode::weighted;
      } else {
        error = DoError{value_offset, "mode: expected random|sequence|weighted"};
        return fail(Err::config, error.message);
      }
    } else if (key == "on_guard") {
      if (*value == "rotate") {
        step.on_guard_rotate = true;
      } else if (*value == "none") {
        step.on_guard_rotate = false;
      } else {
        error = DoError{value_offset, "on_guard: expected rotate|none"};
        return fail(Err::config, error.message);
      }
    } else if (key == "pulse") {
      if (step.kind != StepKind::udp_morph) {
        error = DoError{value_offset, "pulse: only used by 'udp-morph'"};
        return fail(Err::config, error.message);
      }
      const auto duration = parse_duration_ms_impl(*value);
      if (!duration.has_value()) {
        error = DoError{value_offset, "pulse: expected duration like 10s, 500ms or 1m"};
        return fail(Err::config, error.message);
      }
      step.pulse_ms = *duration;
    } else if (key == "pulse_count") {
      if (step.kind != StepKind::udp_morph) {
        error = DoError{value_offset, "pulse_count: only used by 'udp-morph'"};
        return fail(Err::config, error.message);
      }
      const auto number = parse_number(*value, error, value_offset);
      if (!number || *number < 1 || *number > 16) {
        error = DoError{value_offset, "pulse_count: expected 1..16"};
        return fail(Err::config, error.message);
      }
      step.pulse_count = static_cast<std::uint8_t>(*number);
    } else if (key == "auto_ttl") {
      step.auto_ttl = *value != "false";
    } else if (key == "auto_ttl_max") {
      const auto number = parse_number(*value, error, value_offset);
      if (!number || *number < 2 || *number > 12) {
        error = DoError{value_offset, "auto_ttl_max: expected 2..12"};
        return fail(Err::config, error.message);
      }
      step.auto_ttl_max = static_cast<std::uint8_t>(*number);
    } else if (key == "mutate") {
      const auto ranges = parse_mutate_ranges_impl(*value);
      if (!ranges.has_value()) {
        error = DoError{value_offset, "mutate: expected offset:length, ..."};
        return fail(Err::config, error.message);
      }
      step.mutate_ranges = *ranges;
    } else if (key == "sni") {
      step.sni = *value;
    } else if (key == "alpn") {
      step.alpn = *value;
    } else if (key == "udplen") {
      if (step.kind == StepKind::udp_morph) {
        const auto range = parse_range(*value, 64, 1400, value_offset, error);
        if (!range) {
          return std::unexpected(range.error());
        }
        step.udp_len_min = static_cast<std::uint16_t>(range->first);
        step.udp_len_max = static_cast<std::uint16_t>(range->second);
      } else {
        const auto number = parse_number(*value, error, value_offset);
        if (!number) {
          return std::unexpected(number.error());
        }
        step.udp_len = static_cast<std::uint16_t>(*number);
      }
    } else if (key == "source") {
      step.source = *value;
    } else if (key == "overlap") {
      const auto number = parse_number(*value, error, value_offset);
      if (!number) {
        return std::unexpected(number.error());
      }
      step.overlap = static_cast<std::uint16_t>(*number);
    } else if (key == "pattern") {
      step.pattern = *value;
    } else if (key == "blob") {
      step.blob = *value;
    } else if (key == "repeats" || key == "count") {
      if (step.kind == StepKind::udp_morph) {
        const auto range = parse_range(*value, 1, 16, value_offset, error);
        if (!range) {
          return std::unexpected(range.error());
        }
        step.repeats_min = static_cast<std::uint8_t>(range->first);
        step.repeats_max = static_cast<std::uint8_t>(range->second);
      } else {
        const auto number = parse_number(*value, error, value_offset);
        if (!number) {
          return std::unexpected(number.error());
        }
        step.repeats = static_cast<std::uint8_t>(*number);
      }
    } else if (key == "window") {
      const auto number = parse_number(*value, error, value_offset);
      if (!number) {
        return std::unexpected(number.error());
      }
      step.window = static_cast<std::uint16_t>(*number);
    } else if (key == "mss") {
      const auto number = parse_number(*value, error, value_offset);
      if (!number) {
        return std::unexpected(number.error());
      }
      step.mss = static_cast<std::uint16_t>(*number);
    } else if (key == "delay") {
      const auto number = parse_number(*value, error, value_offset);
      if (!number) {
        return std::unexpected(number.error());
      }
      step.delay_us = *number;
    } else if (key == "padencap") {
      const auto number = parse_number(*value, error, value_offset);
      if (!number) {
        return std::unexpected(number.error());
      }
      step.padencap = static_cast<std::uint16_t>(*number);
    } else if (key == "set" || key == "unset") {
      const auto flags = parse_flags(*value, value_offset, error);
      if (!flags) {
        return std::unexpected(flags.error());
      }
      if (key == "set") {
        step.flags_set = *flags;
      } else {
        step.flags_unset = *flags;
      }
    } else if (key == "dupsid") {
      step.dupsid = *value != "false";
    } else if (key == "first") {
      step.first = *value != "false";
    } else {
      error = DoError{key_offset, "unknown argument '" + std::string(key) + "'"};
      return fail(Err::config, error.message);
    }
    return {};
  }

  // Bare flags: dupsid, first.
  if (key == "dupsid") {
    step.dupsid = true;
    return {};
  }
  if (key == "first") {
    step.first = true;
    return {};
  }
  if (key == "auto_ttl") {
    step.auto_ttl = true;
    return {};
  }
  // Positional shorthand: split(sni+1), ttl(4), dup(3), seqovl(8).
  std::string_view token = key;
  if (cursor.peek() == ':') {
    ++cursor.pos;  // "abs:16"
    const std::string_view tail = cursor.bare_value();
    token = cursor.text.substr(key_offset, (cursor.pos - key_offset));
    (void)tail;
  } else if (cursor.peek() == '+' || cursor.peek() == '-') {
    ++cursor.pos;  // sign
    const std::string_view rest = cursor.identifier();
    token = cursor.text.substr(key_offset, (cursor.pos - key_offset));
    (void)rest;
  }
  if (step.kind == StepKind::split || step.kind == StepKind::disorder ||
      step.kind == StepKind::ipfrag || step.kind == StepKind::tlsrec ||
      step.kind == StepKind::tamper) {
    step.at = std::string(token);
    return {};
  }
  if (step.kind == StepKind::ttl) {
    const auto number = parse_number(token, error, key_offset);
    if (!number) {
      return std::unexpected(number.error());
    }
    step.fake_ttl = static_cast<std::uint8_t>(*number);
    return {};
  }
  if (step.kind == StepKind::dup) {
    const auto number = parse_number(token, error, key_offset);
    if (!number) {
      return std::unexpected(number.error());
    }
    step.repeats = static_cast<std::uint8_t>(*number);
    return {};
  }
  if (step.kind == StepKind::seqovl) {
    const auto number = parse_number(token, error, key_offset);
    if (!number) {
      return std::unexpected(number.error());
    }
    step.overlap = static_cast<std::uint16_t>(*number);
    return {};
  }
  error = DoError{key_offset, "unexpected argument '" + std::string(key) + "'"};
  return fail(Err::config, error.message);
}

Result<Step> parse_step(Cursor& cursor, DoError& error) {
  const std::size_t start = cursor.pos;
  const std::string_view name = cursor.step_name();
  if (name.empty()) {
    error = DoError{start, "expected a step name"};
    return fail(Err::config, error.message);
  }
  Step step;
  step.fake_ttl = 0;  // inherit unless the DSL says otherwise
  if (name == "split") {
    step.kind = StepKind::split;
  } else if (name == "disorder") {
    step.kind = StepKind::disorder;
  } else if (name == "ipfrag") {
    step.kind = StepKind::ipfrag;
  } else if (name == "fake") {
    step.kind = StepKind::fake;
  } else if (name == "ttl") {
    step.kind = StepKind::ttl;
  } else if (name == "dup") {
    step.kind = StepKind::dup;
  } else if (name == "seqovl") {
    step.kind = StepKind::seqovl;
  } else if (name == "tlsrec") {
    step.kind = StepKind::tlsrec;
  } else if (name == "oob") {
    step.kind = StepKind::oob;
  } else if (name == "tamper") {
    step.kind = StepKind::tamper;
  } else if (name == "quic-block") {
    step.kind = StepKind::quic_block;
  } else if (name == "wssize") {
    step.kind = StepKind::wssize;
  } else if (name == "mss") {
    step.kind = StepKind::mss;
  } else if (name == "quic-desync") {
    step.kind = StepKind::quic_desync;
  } else if (name == "multisplit") {
    step.kind = StepKind::multisplit;
  } else if (name == "udp-fake") {
    step.kind = StepKind::udp_fake;
  } else if (name == "udp-morph") {
    step.kind = StepKind::udp_morph;
    step.repeats = 0;
  } else if (name == "drop") {
    step.kind = StepKind::drop;
  } else if (name == "accept") {
    step.kind = StepKind::accept;
  } else {
    error = DoError{start, "unknown step '" + std::string(name) + "'"};
    return fail(Err::config, error.message);
  }

  cursor.skip_space();
  if (!cursor.consume("(")) {
    return step;
  }
  cursor.skip_space();
  if (cursor.consume(")")) {
    return step;
  }
  for (;;) {
    cursor.skip_space();
    const auto argument = parse_step_argument(cursor, step, error);
    if (!argument) {
      return std::unexpected(argument.error());
    }
    cursor.skip_space();
    if (cursor.consume(",")) {
      continue;
    }
    if (cursor.consume(")")) {
      break;
    }
    error = DoError{cursor.pos, "expected ',' or ')'"};
    return fail(Err::config, error.message);
  }
  return step;
}

std::string quote_value(std::string_view value) {
  bool needs_quotes = value.empty();
  for (const char symbol : value) {
    const bool safe = (symbol >= 'a' && symbol <= 'z') || (symbol >= 'A' && symbol <= 'Z') ||
                      (symbol >= '0' && symbol <= '9') || symbol == '_' || symbol == '.' ||
                      symbol == ':' || symbol == '+' || symbol == '-';
    if (!safe) {
      needs_quotes = true;
      break;
    }
  }
  if (!needs_quotes) {
    return std::string(value);
  }
  std::string quoted = "'";
  for (const char symbol : value) {
    if (symbol == '\'' || symbol == '\\') {
      quoted.push_back('\\');
    }
    quoted.push_back(symbol);
  }
  quoted.push_back('\'');
  return quoted;
}

}  // namespace

std::optional<std::vector<std::pair<std::uint16_t, std::uint16_t>>> parse_mutate_ranges(
    std::string_view text) {
  return parse_mutate_ranges_impl(text);
}

std::optional<std::uint32_t> parse_duration_ms(std::string_view text) {
  return parse_duration_ms_impl(text);
}

Result<std::vector<Step>> parse_do(std::string_view text, DoError& error) {
  Cursor cursor{text, 0};
  std::vector<Step> steps;
  cursor.skip_space();
  if (cursor.done()) {
    error = DoError{0, "empty do pipeline"};
    return fail(Err::config, error.message);
  }
  for (;;) {
    if (steps.size() >= k_max_steps) {
      error = DoError{cursor.pos, "too many steps in one strategy"};
      return fail(Err::config, error.message);
    }
    const auto step = parse_step(cursor, error);
    if (!step) {
      return std::unexpected(step.error());
    }
    steps.push_back(*step);
    cursor.skip_space();
    if (cursor.done()) {
      break;
    }
    if (!cursor.consume("->")) {
      error = DoError{cursor.pos, "expected '->' between steps"};
      return fail(Err::config, error.message);
    }
    cursor.skip_space();
  }
  return steps;
}

std::string serialize_do(const std::vector<Step>& steps) {
  std::string out;
  for (std::size_t i = 0; i < steps.size(); ++i) {
    if (i != 0) {
      out.append(" -> ");
    }
    const Step& step = steps[i];
    out.append(to_string(step.kind));
    std::vector<std::string> arguments;
    if (!step.at.empty()) {
      arguments.push_back("at=" + quote_value(step.at));
    }
    if (step.kind != StepKind::udp_morph &&
        (step.kind == StepKind::fake || step.kind == StepKind::ttl) && step.fake_ttl != 0) {
      arguments.push_back("ttl=" + str::from_u64(step.fake_ttl));
    }
    if (!step.sni.empty()) {
      arguments.push_back("sni=" + quote_value(step.sni));
    }
    if (!step.source.empty()) {
      arguments.push_back("source=" + quote_value(step.source));
    }
    if (!step.alpn.empty()) {
      arguments.push_back("alpn=" + quote_value(step.alpn));
    }
    if (step.kind == StepKind::udp_morph) {
      if (!step.pool.empty()) {
        arguments.push_back("pool=" + quote_value(step.pool));
      }
      arguments.push_back(
          std::string("mode=") +
          (step.morph_mode == UdpMorphMode::sequence
               ? "sequence"
               : (step.morph_mode == UdpMorphMode::weighted ? "weighted" : "random")));
      if (step.on_guard_rotate) {
        arguments.push_back("on_guard=rotate");
      }
      if (step.auto_ttl) {
        arguments.push_back("auto_ttl");
      }
      if (step.auto_ttl_max != 7) {
        arguments.push_back("auto_ttl_max=" + str::from_u64(step.auto_ttl_max));
      }
      if (step.pulse_ms != 0) {
        arguments.push_back("pulse=" + str::from_u64(step.pulse_ms) + "ms");
      }
      if (step.pulse_count != 0) {
        arguments.push_back("pulse_count=" + str::from_u64(step.pulse_count));
      }
      if (!step.mutate_ranges.empty()) {
        std::string spans;
        for (const auto& [offset, length] : step.mutate_ranges) {
          if (!spans.empty()) {
            spans += ", ";
          }
          spans += str::from_u64(offset) + ":" + str::from_u64(length);
        }
        arguments.push_back("mutate=" + quote_value(spans));
      }
      if (step.repeats_min != 0 || step.repeats_max != 0) {
        arguments.push_back("repeats=" + str::from_u64(step.repeats_min) + ".." +
                            str::from_u64(step.repeats_max));
      }
      if (step.udp_len_min != 0 || step.udp_len_max != 0) {
        arguments.push_back("udplen=" + str::from_u64(step.udp_len_min) + ".." +
                            str::from_u64(step.udp_len_max));
      }
      if (step.ttl_min != 0 || step.ttl_max != 0) {
        arguments.push_back("ttl=" + str::from_u64(step.ttl_min) + ".." +
                            str::from_u64(step.ttl_max));
      }
    } else {
      if (step.udp_len != 0) {
        arguments.push_back("udplen=" + str::from_u64(step.udp_len));
      }
    }
    if (step.dupsid) {
      arguments.push_back("dupsid");
    }
    if (step.first) {
      arguments.push_back("first");
    }
    if (step.kind == StepKind::seqovl) {
      arguments.push_back("overlap=" + str::from_u64(step.overlap));
    }
    if (!step.pattern.empty()) {
      arguments.push_back("pattern=" + quote_value(step.pattern));
    }
    if (step.delay_us != 0) {
      arguments.push_back("delay=" + str::from_u64(step.delay_us));
    }
    if (step.padencap != 0) {
      arguments.push_back("padencap=" + str::from_u64(step.padencap));
    }
    if (step.repeats != 0) {
      arguments.push_back("repeats=" + str::from_u64(step.repeats));
    }
    if (step.window != 0) {
      arguments.push_back("window=" + str::from_u64(step.window));
    }
    if (step.mss != 0) {
      arguments.push_back("mss=" + str::from_u64(step.mss));
    }
    if (!step.fool.empty()) {
      std::string fools;
      for (const Fooling layer : step.fool) {
        if (!fools.empty()) {
          fools.push_back('+');
        }
        fools.append(to_string(layer));
      }
      arguments.push_back("fool=" + fools);
    }
    if (!arguments.empty()) {
      out.push_back('(');
      out.append(str::join(arguments, ","));
      out.push_back(')');
    }
  }
  return out;
}

}  // namespace kestrel::cfg
