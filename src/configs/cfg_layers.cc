#include "configs/cfg_layers.h"

#include <array>
#include <string>
#include <string_view>
#include <utility>

namespace kestrel::cfg {

namespace {

void set_source(LayeredConfig& out, std::string_view field, std::string_view layer) {
  for (auto& [name, source] : out.sources) {
    if (name == field) {
      source = layer;
      return;
    }
  }
  out.sources.emplace_back(std::string(field), std::string(layer));
}

}  // namespace

LayeredConfig apply_cli(Config base, const CliOverrides& overrides) {
  LayeredConfig out;
  out.config = std::move(base);

  constexpr std::array<std::string_view, 8> k_fields = {"schema_version", "table",     "queue_out",
                                                        "queue_in",       "fail_open", "fake_ttl",
                                                        "log_level",      "log_format"};
  for (const std::string_view field : k_fields) {
    set_source(out, field, "default");
  }

  if (overrides.table.has_value()) {
    out.config.table = *overrides.table;
    set_source(out, "table", "cli");
  }
  if (overrides.queue_out.has_value()) {
    out.config.queues.out = *overrides.queue_out;
    set_source(out, "queue_out", "cli");
  }
  if (overrides.queue_in.has_value()) {
    out.config.queues.in = *overrides.queue_in;
    set_source(out, "queue_in", "cli");
  }
  if (overrides.fail_open.has_value()) {
    out.config.fail_open = *overrides.fail_open;
    set_source(out, "fail_open", "cli");
  }
  if (overrides.fake_ttl.has_value()) {
    out.config.fake_ttl = *overrides.fake_ttl;
    set_source(out, "fake_ttl", "cli");
  }
  if (overrides.log_level.has_value()) {
    out.config.log_level = *overrides.log_level;
    set_source(out, "log_level", "cli");
  }
  if (overrides.log_format.has_value()) {
    out.config.log_format = *overrides.log_format;
    set_source(out, "log_format", "cli");
  }

  return out;
}

}  // namespace kestrel::cfg
