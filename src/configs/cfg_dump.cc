#include "configs/cfg_dump.h"

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include "configs/cfg_do.h"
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

std::string toml_string(std::string_view value) {
  std::string out = "\"";
  for (const char symbol : value) {
    if (symbol == '"' || symbol == '\\') {
      out.push_back('\\');
    }
    out.push_back(symbol);
  }
  out.push_back('"');
  return out;
}

std::string toml_array(const std::vector<std::string>& items) {
  std::string out = "[";
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i != 0) {
      out.append(", ");
    }
    out.append(toml_string(items[i]));
  }
  out.push_back(']');
  return out;
}

std::string hex_text(const std::vector<std::uint8_t>& data) {
  static constexpr char k_hex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (const std::uint8_t byte : data) {
    out.push_back(k_hex[byte >> 4u]);
    out.push_back(k_hex[byte & 0x0Fu]);
  }
  return out;
}

std::string toml_uint_array(const std::vector<std::uint32_t>& items) {
  std::string out = "[";
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i != 0) {
      out.append(", ");
    }
    out.append(str::from_u64(items[i]));
  }
  out.push_back(']');
  return out;
}

std::string bool_text(bool value) {
  return value ? "true" : "false";
}

}  // namespace

std::string dump_text(const Config& config) {
  std::string out;
  out.append("# Kestrel config (schema_version = ").append(str::from_u64(k_schema_version));
  out.append(")\n");
  append_key(out, "schema_version", str::from_u64(config.schema_version));
  append_key(out, "table", toml_string(config.table));
  append_key(out, "queue_out", str::from_u64(config.queues.out));
  append_key(out, "queue_in", str::from_u64(config.queues.in));
  append_key(out, "fail_open", bool_text(config.fail_open));
  append_key(out, "fake_ttl", str::from_u64(config.fake_ttl));
  append_key(out, "voice_guard", bool_text(config.voice_guard.enabled));
  append_key(out, "voice_guard_silence_ms", str::from_u64(config.voice_guard.silence_ms));
  append_key(out, "voice_guard_min_packets", str::from_u64(config.voice_guard.min_packets));
  append_key(out, "voice_guard_cooldown_ms", str::from_u64(config.voice_guard.cooldown_ms));
  append_key(out, "voice_guard_max_rearms", str::from_u64(config.voice_guard.max_rearms));
  append_key(out, "log_level", toml_string(log::to_json(config.log_level)));
  append_key(out, "log_format",
             toml_string(config.log_format == log::Format::pretty
                             ? "pretty"
                             : (config.log_format == log::Format::plain ? "plain" : "json")));

  if (!config.lists.empty()) {
    out.append("\n[lists]\n");
    for (const ListDef& list : config.lists) {
      if (list.file.empty()) {
        std::vector<std::string> entries = list.domains;
        entries.insert(entries.end(), list.nets.begin(), list.nets.end());
        out.append(list.name);
        out.append(" = ");
        out.append(toml_array(entries));
        out.push_back('\n');
      } else {
        out.append(list.name);
        out.append(" = { file = ");
        out.append(toml_string(list.file));
        out.append(" }\n");
      }
    }
  }

  for (const BlobPool& pool : config.blob_pools) {
    out.push_back('\n');
    out.append("[blob_pool.");
    out.append(pool.name);
    out.append("]\n");
    if (pool.inline_blobs) {
      std::vector<std::string> hex;
      hex.reserve(pool.blobs.size());
      for (const auto& blob : pool.blobs) {
        hex.push_back(hex_text(blob));
      }
      append_key(out, "blobs_hex", toml_array(hex));
    } else {
      append_key(out, "blobs", toml_array(pool.blob_paths));
    }
    if (!pool.weights.empty()) {
      append_key(out, "weights", toml_uint_array(pool.weights));
    }
    append_key(out, "repeats", toml_uint_array({pool.repeats_min, pool.repeats_max}));
    if (pool.udp_len_min != 0 || pool.udp_len_max != 0) {
      append_key(out, "udplen", toml_uint_array({pool.udp_len_min, pool.udp_len_max}));
    }
    if (pool.ttl_min != 0 || pool.ttl_max != 0) {
      append_key(out, "ttl", toml_uint_array({pool.ttl_min, pool.ttl_max}));
    }
  }

  for (const Strategy& strategy : config.strategies) {
    out.push_back('\n');
    out.append("[strategy.");
    out.append(strategy.name);
    out.append("]\n");
    if (!strategy.dports.empty() || !strategy.dport_ranges.empty()) {
      std::vector<std::string> ports;
      ports.reserve(strategy.dports.size() + strategy.dport_ranges.size());
      for (const std::uint16_t port : strategy.dports) {
        ports.push_back(str::from_u64(port));
      }
      for (const DportRange& range : strategy.dport_ranges) {
        ports.push_back(str::from_u64(range.first) + "-" + str::from_u64(range.last));
      }
      append_key(out, "dports", toml_array(ports));
    }
    append_key(out, "l7", toml_string(to_string(strategy.l7)));
    if (!strategy.dpi.empty()) {
      append_key(out, "dpi", toml_string(strategy.dpi));
    }
    if (!strategy.lists.empty()) {
      append_key(out, "lists", toml_array(strategy.lists));
    }
    if (!strategy.hosts.empty()) {
      append_key(out, "hosts", toml_array(strategy.hosts));
    }
    append_key(out, "do", toml_string(serialize_do(strategy.steps)));
  }
  return out;
}

std::string dump_json(const Config& config) {
  std::string out = "{\n  \"schema_version\": ";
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
  out.append(",\n  \"voice_guard\": ");
  out.append(bool_text(config.voice_guard.enabled));
  out.append(",\n  \"voice_guard_silence_ms\": ");
  out.append(str::from_u64(config.voice_guard.silence_ms));
  out.append(",\n  \"voice_guard_min_packets\": ");
  out.append(str::from_u64(config.voice_guard.min_packets));
  out.append(",\n  \"voice_guard_cooldown_ms\": ");
  out.append(str::from_u64(config.voice_guard.cooldown_ms));
  out.append(",\n  \"voice_guard_max_rearms\": ");
  out.append(str::from_u64(config.voice_guard.max_rearms));
  out.append(",\n  \"log_level\": \"");
  out.append(log::to_json(config.log_level));
  out.append("\",\n  \"log_format\": \"");
  out.append(config.log_format == log::Format::pretty
                 ? "pretty"
                 : (config.log_format == log::Format::plain ? "plain" : "json"));
  out.append("\",\n  \"blob_pools\": {");
  for (std::size_t i = 0; i < config.blob_pools.size(); ++i) {
    if (i != 0) {
      out.push_back(',');
    }
    const BlobPool& pool = config.blob_pools[i];
    out.append("\n    \"");
    out.append(log::json_escape(pool.name));
    out.append("\": {\"blobs\": [");
    if (!pool.inline_blobs) {
      for (std::size_t b = 0; b < pool.blob_paths.size(); ++b) {
        if (b != 0) {
          out.append(", ");
        }
        out.push_back('"');
        out.append(log::json_escape(pool.blob_paths[b]));
        out.push_back('"');
      }
    }
    out.append("], \"repeats\": [");
    out.append(str::from_u64(pool.repeats_min));
    out.append(", ");
    out.append(str::from_u64(pool.repeats_max));
    out.append("]}");
  }
  out.append("\n  },\n  \"lists\": {");
  for (std::size_t i = 0; i < config.lists.size(); ++i) {
    if (i != 0) {
      out.push_back(',');
    }
    const ListDef& list = config.lists[i];
    out.append("\n    \"");
    out.append(log::json_escape(list.name));
    out.append("\": {");
    if (!list.file.empty()) {
      out.append("\"file\": \"");
      out.append(log::json_escape(list.file));
      out.push_back('"');
    } else {
      out.append("\"domains\": [");
      for (std::size_t d = 0; d < list.domains.size(); ++d) {
        if (d != 0) {
          out.append(", ");
        }
        out.push_back('"');
        out.append(log::json_escape(list.domains[d]));
        out.push_back('"');
      }
      out.append("], \"nets\": [");
      for (std::size_t n = 0; n < list.nets.size(); ++n) {
        if (n != 0) {
          out.append(", ");
        }
        out.push_back('"');
        out.append(log::json_escape(list.nets[n]));
        out.push_back('"');
      }
      out.push_back(']');
    }
    out.push_back('}');
  }
  out.append("\n  },\n  \"strategies\": [");
  for (std::size_t s = 0; s < config.strategies.size(); ++s) {
    const Strategy& strategy = config.strategies[s];
    if (s != 0) {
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
    out.append("\",\n      \"lists\": [");
    for (std::size_t l = 0; l < strategy.lists.size(); ++l) {
      if (l != 0) {
        out.append(", ");
      }
      out.push_back('"');
      out.append(log::json_escape(strategy.lists[l]));
      out.push_back('"');
    }
    out.append("],\n      \"hosts\": [");
    for (std::size_t h = 0; h < strategy.hosts.size(); ++h) {
      if (h != 0) {
        out.append(", ");
      }
      out.push_back('"');
      out.append(log::json_escape(strategy.hosts[h]));
      out.push_back('"');
    }
    out.append("],\n      \"do\": \"");
    out.append(log::json_escape(serialize_do(strategy.steps)));
    out.append("\"\n    }");
  }
  out.append("\n  ]\n}\n");
  return out;
}

std::string schema_json() {
  return R"JSON({
  "schema_version": 2,
  "fields": {
    "schema_version": "u32, must equal 2 (v1 configs must be migrated, see ADR-5)",
    "table": "string, [a-z0-9_], length 1..31, default \"kestrel\"",
    "queue_out": "u16, nfqueue number for egress interception",
    "queue_in": "u16, nfqueue number for ingress observations",
    "fail_open": "bool, default true",
    "fake_ttl": "u8, 1..32, default 8",
    "voice_guard": "bool, default false; re-arm udp-fake(first) when incoming UDP voice stalls",
    "voice_guard_silence_ms": "u64, 100..60000, default 1200",
    "voice_guard_min_packets": "u32, 1..1000, default 8",
    "voice_guard_cooldown_ms": "u64, 0..60000, default 5000",
    "voice_guard_max_rearms": "u8, 0..20, default 3",
    "log_level": "err|warn|info|debug|trace",
    "log_format": "pretty|plain|json",
    "lists": "named lists: youtube = [\"youtube.com\"] or general = { file = \"/path/list.txt\" }",
    "strategies": "array of [strategy.<name>] tables, at least one",
    "blob_pools": "named [blob_pool.<name>] tables: blobs, optional weights and ranges"
  },
  "blob_pool_fields": {
    "blobs": "array of 1..32 blob paths (loaded at config time)",
    "blobs_hex": "inline array of 1..32 hex-encoded blobs instead of paths",
    "weights": "optional array of non-negative integers, same length as blobs",
    "repeats": "[min, max], 1..16, default [4, 4]",
    "udplen": "optional [min, max], 64..1400",
    "ttl": "optional [min, max], 1..32",
    "mutate": "optional string 'offset:length, ...' for random in-place bytes per fake copy"
  },
  "strategy_fields": {
    "name": "table suffix, unique, non-empty",
    "dports": "array of u16 or \"lo-hi\" ranges, empty means any port",
    "l7": "any|tls|http|quic|udp|stun|rtp",
    "lists": "array of [lists] names; empty means any host (fallback strategy)",
    "hosts": "array of host patterns, exact or parent domain",
    "do": "pipeline DSL: step(args) -> step(args) -> ..."
  },
  "step_fields": {
    "do": "split|multisplit|disorder|ipfrag|tlsrec|oob|tamper|wssize|mss|quic-desync|udp-fake|udp-morph|fake|ttl|dup|seqovl|drop|accept|quic-block",
    "at": "position: abs:N|sni|host|sni+N|sni-N|host+N|host-N (split/disorder/ipfrag)",
    "fool": "ttl|badsum|badseq|md5sig|ipid|hopbyhop|hopbyhop2|ts|datanoack|badack joined with +",
    "overlap": "u16, 1..1024 (seqovl)",
    "pattern": "hex payload (seqovl prefix, fake/oob byte, udp-fake fallback)",
    "blob": "file path with a captured fake datagram (udp-fake)",
    "first": "udp-fake/udp-morph: emit decoys only for the first datagram of a UDP flow",
    "pool": "udp-morph: name of a [blob_pool.<name>] table",
    "mode": "udp-morph: random|sequence|weighted",
    "on_guard": "udp-morph: rotate|none (rotate on voice_guard rearm)",
    "repeats": "udp-fake: N copies; udp-morph: range lo..hi (1..16)",
    "udplen": "udp-fake: pad target; udp-morph: range lo..hi (64..1400)",
    "ttl": "udp-fake/udp-morph: hop limit; udp-morph: range lo..hi (1..32)",
    "mutate": "udp-morph/udp-fake: random byte spans 'offset:length, ...' per fake copy",
    "pulse": "udp-morph: proactive pulse interval (10s, 500ms, 1m); requires first",
    "pulse_count": "udp-morph: fake copies in one pulse burst, 1..16 (default 1)",
    "auto_ttl": "udp-morph: probe ICMP Time Exceeded and learn provider TTL; fallback is ttl range",
    "auto_ttl_max": "udp-morph: highest probe TTL, 2..12 (default 7)",
    "sni": "fake SNI override (source=real-ch, stage 2)",
    "source": "blob | real-ch",
    "dupsid": "keep the real SessionID (source=real-ch)"
  },
  "do_examples": [
    "fake(ttl=4, sni='google.com', fool=badsum+md5sig) -> disorder(at=sni+1)",
    "split(sni) -> fake(fool=ttl+badseq)",
    "udp-morph(pool=voice_pool, mode=weighted, on_guard=rotate, first, pulse=10s, pulse_count=3, auto_ttl)",
    "seqovl(overlap=8, pattern=0011223344556677)"
  ]
}
)JSON";
}

}  // namespace kestrel::cfg
