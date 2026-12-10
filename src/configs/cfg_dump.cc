#include "configs/cfg_dump.h"

#include "log/log_fmt.h"
#include "util/str.h"

namespace kestrel::cfg {

namespace {

void append_key(std::string& out, std::string_view key, std::string_view value) {
  out.append(key);
  out.append(" = ");
  out.append(value);
  out.push_back('\n');
}

std::string bool_text(bool value) {
  return value ? "true" : "false";
}

std::string dports_text(const std::vector<std::uint16_t>& dports) {
  std::vector<std::string> parts;
  parts.reserve(dports.size());
  for (const std::uint16_t port : dports) {
    parts.push_back(str::from_u64(port));
  }
  return str::join(parts, ",");
}

std::string fooling_text(const std::vector<Fooling>& fool) {
  std::vector<std::string> parts;
  parts.reserve(fool.size());
  for (const Fooling value : fool) {
    parts.emplace_back(to_string(value));
  }
  return str::join(parts, ",");
}

}  // namespace

std::string dump_text(const Config& config) {
  std::string out;
  append_key(out, "schema_version", str::from_u64(config.schema_version));
  append_key(out, "table", config.table);
  append_key(out, "queue_out", str::from_u64(config.queues.out));
  append_key(out, "queue_in", str::from_u64(config.queues.in));
  append_key(out, "fail_open", bool_text(config.fail_open));
  append_key(out, "fake_ttl", str::from_u64(config.fake_ttl));
  append_key(out, "log_level", log::to_json(config.log_level));
  append_key(out, "log_format",
             config.log_format == log::Format::pretty
                 ? "pretty"
                 : (config.log_format == log::Format::plain ? "plain" : "json"));

  for (const Strategy& strategy : config.strategies) {
    out.append("\n[[strategy]]\n");
    append_key(out, "name", strategy.name);
    append_key(out, "dports", dports_text(strategy.dports));
    append_key(out, "l7", to_string(strategy.l7));
    if (!strategy.hosts.empty()) {
      append_key(out, "hosts", str::join(strategy.hosts, ","));
    }
    for (const Step& step : strategy.steps) {
      out.append("\n[[strategy.step]]\n");
      append_key(out, "do", to_string(step.kind));
      if (!step.at.empty()) {
        append_key(out, "at", step.at);
      }
      if (step.kind == StepKind::fake || step.kind == StepKind::ttl) {
        append_key(out, "fake_ttl", str::from_u64(step.fake_ttl));
      }
      if (step.kind == StepKind::seqovl) {
        append_key(out, "overlap", str::from_u64(step.overlap));
        if (!step.pattern.empty()) {
          append_key(out, "pattern", step.pattern);
        }
      }
      if (step.repeats != 0) {
        append_key(out, "repeats", str::from_u64(step.repeats));
      }
      if (!step.fool.empty()) {
        append_key(out, "fool", fooling_text(step.fool));
      }
    }
  }
  return out;
}

std::string dump_json(const Config& config) {
  std::string out;
  out.append("{\n  \"schema_version\": ");
  out.append(str::from_u64(config.schema_version));
  out.append(",\n  \"table\": \"");
  out.append(log::json_escape(config.table));
  out.append("\",\n  \"queue_out\": ");
  out.append(str::from_u64(config.queues.out));
  out.append(",\n  \"queue_in\": ");
  out.append(str::from_u64(config.queues.in));
  out.append(",\n  \"fail_open\": ");
  out.append(bool_text(config.fail_open));
  out.append(",\n  \"fake_ttl\": ");
  out.append(str::from_u64(config.fake_ttl));
  out.append(",\n  \"log_level\": \"");
  out.append(log::to_json(config.log_level));
  out.append("\",\n  \"log_format\": \"");
  out.append(config.log_format == log::Format::pretty
                 ? "pretty"
                 : (config.log_format == log::Format::plain ? "plain" : "json"));
  out.append("\",\n  \"strategies\": [");

  for (std::size_t i = 0; i < config.strategies.size(); ++i) {
    const Strategy& strategy = config.strategies[i];
    if (i != 0) {
      out.push_back(',');
    }
    out.append("\n    {\n      \"name\": \"");
    out.append(log::json_escape(strategy.name));
    out.append("\",\n      \"dports\": [");
    for (std::size_t p = 0; p < strategy.dports.size(); ++p) {
      if (p != 0) {
        out.append(", ");
      }
      out.append(str::from_u64(strategy.dports[p]));
    }
    out.append("],\n      \"l7\": \"");
    out.append(to_string(strategy.l7));
    out.append("\"");
    if (!strategy.hosts.empty()) {
      out.append(",\n      \"hosts\": [");
      for (std::size_t h = 0; h < strategy.hosts.size(); ++h) {
        if (h != 0) {
          out.append(", ");
        }
        out.push_back('"');
        out.append(log::json_escape(strategy.hosts[h]));
        out.push_back('"');
      }
      out.push_back(']');
    }
    out.append(",\n      \"steps\": [");
    for (std::size_t s = 0; s < strategy.steps.size(); ++s) {
      const Step& step = strategy.steps[s];
      if (s != 0) {
        out.push_back(',');
      }
      out.append("\n        {\"do\": \"");
      out.append(to_string(step.kind));
      out.push_back('"');
      if (!step.at.empty()) {
        out.append(", \"at\": \"");
        out.append(log::json_escape(step.at));
        out.push_back('"');
      }
      if (step.kind == StepKind::fake || step.kind == StepKind::ttl) {
        out.append(", \"fake_ttl\": ");
        out.append(str::from_u64(step.fake_ttl));
      }
      if (step.kind == StepKind::seqovl) {
        out.append(", \"overlap\": ");
        out.append(str::from_u64(step.overlap));
        if (!step.pattern.empty()) {
          out.append(", \"pattern\": \"");
          out.append(log::json_escape(step.pattern));
          out.push_back('"');
        }
      }
      if (step.repeats != 0) {
        out.append(", \"repeats\": ");
        out.append(str::from_u64(step.repeats));
      }
      if (!step.fool.empty()) {
        out.append(", \"fool\": [");
        for (std::size_t f = 0; f < step.fool.size(); ++f) {
          if (f != 0) {
            out.append(", ");
          }
          out.push_back('"');
          out.append(to_string(step.fool[f]));
          out.push_back('"');
        }
        out.push_back(']');
      }
      out.push_back('}');
    }
    out.append("\n      ]\n    }");
  }
  out.append("\n  ]\n}\n");
  return out;
}

std::string schema_json() {
  return R"({
  "schema_version": 1,
  "fields": {
    "schema_version": "u32, must equal 1",
    "table": "string, [a-z0-9_], length 1..31, default \"kestrel\"",
    "queue_out": "u16, nfqueue number for egress interception",
    "queue_in": "u16, nfqueue number for ingress observations",
    "fail_open": "bool, default true",
    "fake_ttl": "u8, 1..32, default 8",
    "log_level": "err|warn|info|debug|trace",
    "log_format": "pretty|plain|json",
    "strategies": "array of strategy objects, at least one"
  },
  "strategy_fields": {
    "name": "string, unique, non-empty",
    "dports": "array of u16, 1..65535",
    "l7": "any|tls|http",
    "hosts": "array of host patterns (exact or parent domain), empty means any",
    "steps": "array of step objects, non-empty; drop/accept may only be the last step"
  },
  "step_fields": {
    "do": "split|disorder|ipfrag|fake|ttl|dup|seqovl|drop|accept",
    "at": "position specifier, required for split|disorder|ipfrag",
    "fake_ttl": "u8, 0..32; 0 means inherit the global fake_ttl",
    "overlap": "u16, 1..1024, required for seqovl",
    "pattern": "hex string for seqovl prefix, empty = zero fill",
    "repeats": "u8, 0..16; fake or dup copies, 0 means the technique default",
    "fool": "array of ttl|badsum|badseq|md5sig|ipid|hopbyhop|hopbyhop2"
  }
}
)";
}

}  // namespace kestrel::cfg
