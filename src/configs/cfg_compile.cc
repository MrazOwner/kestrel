#include "configs/cfg_compile.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <utility>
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

  // --- [lists] ------------------------------------------------------------
  for (std::size_t l = 0; l < config.lists.size(); ++l) {
    const ListDef& list = config.lists[l];
    if (list.name.empty()) {
      return fail(Err::config, "lists[" + str::from_u64(l) + "].name: must not be empty");
    }
    for (std::size_t earlier = 0; earlier < l; ++earlier) {
      if (config.lists[earlier].name == list.name) {
        return fail(Err::config,
                    "lists[" + str::from_u64(l) + "]: duplicate list '" + list.name + "'");
      }
    }
    if (list.domains.empty() && list.nets.empty()) {
      return fail(Err::config,
                  "lists[" + str::from_u64(l) + "]: list '" + list.name + "' is empty");
    }
  }

  // --- [blob_pool.*] -----------------------------------------------------
  for (std::size_t p = 0; p < config.blob_pools.size(); ++p) {
    const BlobPool& pool = config.blob_pools[p];
    const std::string where = "blob_pools[" + str::from_u64(p) + "]";
    if (pool.name.empty()) {
      return fail(Err::config, where + ".name: must not be empty");
    }
    for (std::size_t earlier = 0; earlier < p; ++earlier) {
      if (config.blob_pools[earlier].name == pool.name) {
        return fail(Err::config, where + ": duplicate blob_pool '" + pool.name + "'");
      }
    }
    if (pool.blob_paths.empty() && pool.blobs.empty()) {
      return fail(Err::config, where + ".blobs: must contain at least one blob");
    }
    if (pool.inline_blobs) {
      if (!pool.blob_paths.empty()) {
        return fail(Err::config, where + ": use either blobs or blobs_hex");
      }
    } else if (pool.blobs.size() != pool.blob_paths.size()) {
      return fail(Err::config, where + ".blobs: blob files were not loaded");
    }
    for (std::size_t b = 0; b < pool.blobs.size(); ++b) {
      if (pool.blobs[b].empty() || pool.blobs[b].size() > 65535) {
        return fail(Err::config, where + ".blobs[" + str::from_u64(b) + "]: invalid size");
      }
    }
    if (!pool.weights.empty() && pool.weights.size() != pool.blobs.size()) {
      return fail(Err::config, where + ".weights: must match blobs length");
    }
    if (pool.repeats_min == 0 || pool.repeats_max == 0 || pool.repeats_min > pool.repeats_max ||
        pool.repeats_max > 16) {
      return fail(Err::config, where + ".repeats: expected [min,max] inside 1..16");
    }
    if (!(pool.udp_len_min == 0 && pool.udp_len_max == 0) &&
        (pool.udp_len_min < 64 || pool.udp_len_min > pool.udp_len_max || pool.udp_len_max > 1400)) {
      return fail(Err::config, where + ".udplen: expected [min,max] inside 64..1400");
    }
    if (pool.ttl_min > pool.ttl_max || pool.ttl_max > 32) {
      return fail(Err::config, where + ".ttl: expected [min,max] inside 1..32");
    }
    for (const auto& [offset, length] : pool.mutate) {
      if (length == 0 || length > 4096) {
        return fail(Err::config, where + ".mutate: invalid offset:length range");
      }
    }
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

    if (!strategy.dpi.empty() && strategy.dpi != "checksum-aware" &&
        strategy.dpi != "reassembling" && strategy.dpi != "stateless" && strategy.dpi != "ech") {
      return fail(Err::config, path("strategies", s, ".dpi") +
                                   ": expected checksum-aware|reassembling|stateless|ech, got '" +
                                   strategy.dpi + "'");
    }
    for (std::size_t l = 0; l < strategy.lists.size(); ++l) {
      bool found = false;
      for (const ListDef& definition : config.lists) {
        if (definition.name == strategy.lists[l]) {
          found = true;
          break;
        }
      }
      if (!found) {
        return fail(Err::config, path("strategies", s, ".lists") + "[" + str::from_u64(l) +
                                     "]: unknown list '" + strategy.lists[l] + "'");
      }
    }

    bool seen_morph = false;
    for (std::size_t i = 0; i < strategy.steps.size(); ++i) {
      const Step& step = strategy.steps[i];
      const std::string base = path("strategies", s, ".steps");
      const std::string where = path(base, i);
      const std::string kind = std::string(to_string(step.kind));

      // disorder without a position means "reverse the whole split list".
      const bool needs_position = step.kind == StepKind::split ||
                                  step.kind == StepKind::multisplit ||
                                  step.kind == StepKind::ipfrag || step.kind == StepKind::tlsrec ||
                                  step.kind == StepKind::tamper;
      if (needs_position && step.at.empty()) {
        return fail(Err::config, where + ".at: required for '" + kind + "'");
      }
      if (!needs_position && !step.at.empty() && step.kind != StepKind::quic_desync &&
          step.kind != StepKind::disorder) {
        return fail(Err::config, where + ".at: not used by '" + kind + "'");
      }
      if (step.kind == StepKind::multisplit && (step.repeats < 2 || step.repeats > 8)) {
        return fail(Err::config, where + ".repeats: expected 2..8 segments for 'multisplit', got " +
                                     str::from_u64(step.repeats));
      }
      if (step.kind == StepKind::seqovl && (step.overlap == 0 || step.overlap > 1024)) {
        return fail(Err::config, where + ".overlap: expected 1..1024 for 'seqovl', got " +
                                     str::from_u64(step.overlap));
      }
      if (step.kind == StepKind::seqovl && !step.pattern.empty() &&
          !str::parse_hex(step.pattern).has_value()) {
        return fail(Err::config, where + ".pattern: invalid hex string");
      }
      if (step.kind == StepKind::wssize && step.window == 0) {
        return fail(Err::config, where + ".window: expected 1..65535 for 'wssize'");
      }
      if (step.kind == StepKind::mss && (step.mss == 0 || step.mss > 65495)) {
        return fail(Err::config, where + ".mss: expected 1..65495 for 'mss'");
      }
      if (step.window != 0 && step.kind != StepKind::wssize) {
        return fail(Err::config, where + ".window: only used by 'wssize'");
      }
      if (step.mss != 0 && step.kind != StepKind::mss) {
        return fail(Err::config, where + ".mss: only used by 'mss'");
      }
      if (step.delay_us > 50'000) {
        return fail(Err::config, where + ".delay: expected 0..50000 us");
      }
      if (step.padencap > 1024) {
        return fail(Err::config, where + ".padencap: expected 0..1024 bytes");
      }
      if (step.repeats > 16) {
        return fail(Err::config,
                    where + ".repeats: expected 0..16, got " + str::from_u64(step.repeats));
      }
      if (!step.source.empty() && step.source != "blob" && step.source != "real-ch") {
        return fail(Err::config,
                    where + ".source: expected blob|real-ch, got '" + step.source + "'");
      }
      const bool fake_only_knobs = step.source == "real-ch" || step.dupsid || !step.sni.empty();
      if (fake_only_knobs && step.kind != StepKind::fake &&
          !(step.kind == StepKind::quic_desync && step.source.empty() && !step.dupsid)) {
        return fail(Err::config,
                    where + ".source/sni/dupsid: used by 'fake' (and sni by 'quic-desync')");
      }
      if (!step.sni.empty() && step.source != "real-ch") {
        return fail(Err::config, where + ".sni: requires source=real-ch");
      }
      if (step.dupsid && step.source != "real-ch") {
        return fail(Err::config, where + ".dupsid: requires source=real-ch");
      }
      if (!step.pattern.empty() && step.kind != StepKind::seqovl && step.kind != StepKind::fake &&
          step.kind != StepKind::oob && step.kind != StepKind::quic_desync &&
          step.kind != StepKind::udp_fake) {
        return fail(Err::config,
                    where + ".pattern: only used by seqovl/fake/oob/quic-desync/udp-fake");
      }
      if (!step.blob.empty() && step.kind != StepKind::udp_fake) {
        return fail(Err::config, where + ".blob: only used by 'udp-fake'");
      }
      if (step.first && step.kind != StepKind::udp_fake && step.kind != StepKind::udp_morph) {
        return fail(Err::config, where + ".first: only used by 'udp-fake'/'udp-morph'");
      }
      if (step.udp_len != 0 && step.kind != StepKind::quic_desync &&
          step.kind != StepKind::udp_fake) {
        return fail(Err::config, where + ".udplen: only used by 'quic-desync' and 'udp-fake'");
      }
      if (step.udp_len != 0 && (step.udp_len < 64 || step.udp_len > 1400)) {
        return fail(Err::config, where + ".udplen: expected 64..1400 bytes");
      }
      if (step.kind == StepKind::udp_fake && step.blob.empty() && step.pattern.empty()) {
        return fail(Err::config, where + ".blob or .pattern: required for 'udp-fake'");
      }
      if (step.kind == StepKind::udp_fake && (step.repeats == 0 || step.repeats > 16)) {
        return fail(Err::config, where + ".repeats: expected 1..16 for 'udp-fake', got " +
                                     str::from_u64(step.repeats));
      }
      if (step.auto_ttl && step.kind != StepKind::udp_morph) {
        return fail(Err::config, where + ".auto_ttl: only used by 'udp-morph'");
      }
      if (step.auto_ttl_max != 7 && step.kind != StepKind::udp_morph) {
        return fail(Err::config, where + ".auto_ttl_max: only used by 'udp-morph'");
      }
      if (!step.mutate_ranges.empty() && step.kind != StepKind::udp_fake &&
          step.kind != StepKind::udp_morph) {
        return fail(Err::config, where + ".mutate: only used by 'udp-fake'/'udp-morph'");
      }
      for (const auto& [offset, length] : step.mutate_ranges) {
        if (length == 0 || length > 4096) {
          return fail(Err::config, where + ".mutate: invalid offset:length range");
        }
      }
      if (!step.pattern.empty() && !str::parse_hex(step.pattern).has_value()) {
        return fail(Err::config, where + ".pattern: invalid hex string");
      }
      if (step.sni.size() > 255) {
        return fail(Err::config, where + ".sni: longer than 255 bytes");
      }
      if (step.kind == StepKind::fake || step.kind == StepKind::ttl ||
          step.kind == StepKind::quic_desync) {
        if (step.fake_ttl > 32) {
          return fail(Err::config, where + ".fake_ttl: expected 0..32 (0 = inherit), got " +
                                       str::from_u64(step.fake_ttl));
        }
      }
      if (step.kind == StepKind::udp_morph) {
        if (seen_morph) {
          return fail(Err::config, where + ": only one 'udp-morph' per strategy is supported");
        }
        seen_morph = true;
        if (step.pool.empty()) {
          return fail(Err::config, where + ".pool: required for 'udp-morph'");
        }
        if (!step.blob.empty() || !step.pattern.empty()) {
          return fail(Err::config, where + ".blob/pattern: not used by 'udp-morph'");
        }
        const BlobPool* found = nullptr;
        for (const BlobPool& pool : config.blob_pools) {
          if (pool.name == step.pool) {
            found = &pool;
            break;
          }
        }
        if (found == nullptr) {
          return fail(Err::config, where + ".pool: unknown blob_pool '" + step.pool + "'");
        }
        if (step.morph_mode == UdpMorphMode::weighted && found->weights.empty()) {
          return fail(Err::config,
                      where + ".mode: weighted requires weights in blob_pool '" + step.pool + "'");
        }
        if (step.repeats_min != 0 || step.repeats_max != 0) {
          if (step.repeats_min == 0 || step.repeats_min > step.repeats_max ||
              step.repeats_max > 16) {
            return fail(Err::config, where + ".repeats: expected range inside 1..16");
          }
        }
        if (step.udp_len_min != 0 || step.udp_len_max != 0) {
          if (step.udp_len_min < 64 || step.udp_len_min > step.udp_len_max ||
              step.udp_len_max > 1400) {
            return fail(Err::config, where + ".udplen: expected range inside 64..1400");
          }
        }
        if (step.ttl_min != 0 || step.ttl_max != 0) {
          if (step.ttl_min == 0 || step.ttl_min > step.ttl_max || step.ttl_max > 32) {
            return fail(Err::config, where + ".ttl: expected range inside 1..32");
          }
        }
        if (step.pulse_count != 0 && step.pulse_ms == 0) {
          return fail(Err::config, where + ".pulse_count: requires pulse=...");
        }
        if (step.pulse_ms != 0 && !step.first) {
          return fail(Err::config, where + ".pulse: requires 'first' for 'udp-morph'");
        }
        if (step.auto_ttl_max < 2 || step.auto_ttl_max > 12) {
          return fail(Err::config, where + ".auto_ttl_max: expected 2..12");
        }
        if (step.pulse_count > 16) {
          return fail(Err::config, where + ".pulse_count: expected 1..16");
        }
      }
      const bool terminal = step.kind == StepKind::drop || step.kind == StepKind::accept ||
                            step.kind == StepKind::quic_block;
      if (terminal && i + 1 != strategy.steps.size()) {
        return fail(Err::config, where + ": '" + kind + "' may only be the last step");
      }
    }
  }

  return true;
}

Result<NetRange> parse_net(std::string_view token) {
  NetRange net;
  std::string_view address = token;
  const std::size_t slash = token.find('/');
  if (slash != std::string_view::npos) {
    address = token.substr(0, slash);
    const auto parsed = str::parse_u64(token.substr(slash + 1));
    if (!parsed.has_value()) {
      return fail(Err::config, "list entry '" + std::string(token) + "': invalid prefix");
    }
    net.prefix = static_cast<std::uint8_t>(*parsed);
  }
  const std::string text(address);
  std::array<std::uint8_t, 16> bytes{};
#ifdef _WIN32
  if (::InetPtonA(AF_INET, text.c_str(), bytes.data() + 12) == 1) {
#else
  if (::inet_pton(AF_INET, text.c_str(), bytes.data() + 12) == 1) {
#endif
    net.address = bytes;
    net.ipv6 = false;
    if (slash == std::string_view::npos) {
      net.prefix = 32;
    }
    if (net.prefix > 32) {
      return fail(Err::config, "list entry '" + std::string(token) + "': IPv4 prefix > 32");
    }
    return net;
  }
#ifdef _WIN32
  if (::InetPtonA(AF_INET6, text.c_str(), bytes.data()) == 1) {
#else
  if (::inet_pton(AF_INET6, text.c_str(), bytes.data()) == 1) {
#endif
    net.address = bytes;
    net.ipv6 = true;
    if (slash == std::string_view::npos) {
      net.prefix = 128;
    }
    if (net.prefix > 128) {
      return fail(Err::config, "list entry '" + std::string(token) + "': IPv6 prefix > 128");
    }
    return net;
  }
  return fail(Err::config, "list entry '" + std::string(token) + "': invalid IP address");
}

void mask_into(std::array<std::uint8_t, 16>& address, std::uint8_t prefix, bool ipv6) {
  const std::size_t full = prefix / 8u;
  const std::size_t bits = prefix % 8u;
  if (!ipv6) {
    // IPv4 addresses are stored in the last four bytes (MatchInput layout).
    for (std::size_t j = 0; j < 4; ++j) {
      const std::size_t i = 12 + j;
      if (j > full) {
        address[i] = 0;
      } else if (j == full && bits != 0) {
        const auto mask = static_cast<std::uint8_t>(0xFFu << (8u - bits));
        address[i] = static_cast<std::uint8_t>(address[i] & mask);
      }
    }
    return;
  }
  for (std::size_t i = 0; i < 16; ++i) {
    if (i > full) {
      address[i] = 0;
    } else if (i == full && bits != 0) {
      const auto mask = static_cast<std::uint8_t>(0xFFu << (8u - bits));
      address[i] = static_cast<std::uint8_t>(address[i] & mask);
    }
  }
}

Result<void> merge_net(std::vector<PrefixGroup>& groups, const NetRange& net) {
  std::array<std::uint8_t, 16> masked = net.address;
  mask_into(masked, net.prefix, net.ipv6);
  for (PrefixGroup& group : groups) {
    if (group.prefix == net.prefix && group.ipv6 == net.ipv6) {
      group.masked.push_back(masked);
      return {};
    }
  }
  PrefixGroup group;
  group.prefix = net.prefix;
  group.ipv6 = net.ipv6;
  group.masked.push_back(masked);
  groups.push_back(std::move(group));
  return {};
}

void normalize(CompiledStrategyMatch& match) {
  std::sort(match.domains.begin(), match.domains.end());
  match.domains.erase(std::unique(match.domains.begin(), match.domains.end()), match.domains.end());
  for (PrefixGroup& group : match.nets) {
    std::sort(group.masked.begin(), group.masked.end());
    group.masked.erase(std::unique(group.masked.begin(), group.masked.end()), group.masked.end());
  }
  match.fallback = match.domains.empty() && match.globs.empty() && match.nets.empty();
}

std::string lower_host(std::string_view host) {
  std::string out(host);
  for (char& symbol : out) {
    if (symbol >= 'A' && symbol <= 'Z') {
      symbol = static_cast<char>(symbol - 'A' + 'a');
    }
  }
  return out;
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

  // --- compiled [lists]: sorted domains + prefix groups -------------------
  for (const ListDef& definition : config.lists) {
    CompiledList list;
    list.name = definition.name;
    for (const std::string& domain : definition.domains) {
      list.domains.push_back(lower_host(domain));
    }
    std::sort(list.domains.begin(), list.domains.end());
    list.domains.erase(std::unique(list.domains.begin(), list.domains.end()), list.domains.end());
    for (const std::string& token : definition.nets) {
      const auto net = parse_net(token);
      if (!net) {
        return std::unexpected(net.error());
      }
      const auto merged = merge_net(list.nets, *net);
      if (!merged) {
        return std::unexpected(merged.error());
      }
    }
    std::sort(list.nets.begin(), list.nets.end(),
              [](const PrefixGroup& left, const PrefixGroup& right) {
                if (left.ipv6 != right.ipv6) {
                  return !left.ipv6;
                }
                return left.prefix > right.prefix;  // longest prefix first
              });
    compiled.lists.push_back(std::move(list));
  }

  // --- compiled per-strategy matchers -------------------------------------
  for (const Strategy& strategy : config.strategies) {
    CompiledStrategyMatch match;
    for (const std::string& host : strategy.hosts) {
      if (host.find('*') != std::string::npos) {
        match.globs.push_back(lower_host(host));
      } else {
        match.domains.push_back(lower_host(host));
      }
    }
    for (const std::string& list_name : strategy.lists) {
      for (const CompiledList& list : compiled.lists) {
        if (list.name != list_name) {
          continue;
        }
        for (const std::string& domain : list.domains) {
          if (domain.find('*') != std::string::npos) {
            match.globs.push_back(domain);
          } else {
            match.domains.push_back(domain);
          }
        }
        for (const PrefixGroup& group : list.nets) {
          for (const auto& masked : group.masked) {
            NetRange net;
            net.address = masked;
            net.prefix = group.prefix;
            net.ipv6 = group.ipv6;
            const auto merged = merge_net(match.nets, net);
            if (!merged) {
              return std::unexpected(merged.error());
            }
          }
        }
      }
    }
    std::sort(match.nets.begin(), match.nets.end(),
              [](const PrefixGroup& left, const PrefixGroup& right) {
                if (left.ipv6 != right.ipv6) {
                  return !left.ipv6;
                }
                return left.prefix > right.prefix;
              });
    normalize(match);
    compiled.strategies.push_back(std::move(match));
  }

  compiled.hash = hash_bytes(dump_text(config));
  return compiled;
}

}  // namespace kestrel::cfg
