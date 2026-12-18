#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "log/log.h"
#include "log/log_level.h"

namespace kestrel::cfg {

// Version of the configuration contract. Bumping it requires an ADR and a
// migration path: old configs must keep working or fail with a clear message.
inline constexpr std::uint32_t k_schema_version = 2;

// Fields are append-only. Renaming a field is a breaking change.
enum class L7 : std::uint8_t { any = 0, tls = 1, http = 2, quic = 3, udp = 4, stun = 5, rtp = 6 };

enum class Fooling : std::uint8_t {
  ttl = 0,
  badsum = 1,
  badseq = 2,
  md5sig = 3,
  ipid = 4,
  hopbyhop = 5,
  hopbyhop2 = 6,
  ts = 7,
  datanoack = 8,
  badack = 9,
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
  tlsrec = 9,
  oob = 10,
  tamper = 11,
  quic_block = 12,
  wssize = 13,
  mss = 14,
  quic_desync = 15,
  multisplit = 16,
  udp_fake = 17,
  udp_morph = 18,
};

enum class UdpMorphMode : std::uint8_t {
  random = 0,
  sequence = 1,
  weighted = 2,
};

struct Step {
  StepKind kind{StepKind::split};
  // Position specifier, e.g. "sni+0", "abs:12". Required for split/disorder.
  std::string at;
  // Hop limit used by fake/ttl steps.
  std::uint8_t fake_ttl{8};
  // 'multisplit': number of segments (2..8); 'seqovl': overlapping prefix
  // bytes; 'fake'/'dup': copy count.
  // Zero means the technique default (1 fake copy, 2 dup copies).
  std::uint16_t overlap{0};
  std::uint8_t repeats{0};
  // 'udp-fake': captured fake datagram file (loaded at config time).
  std::string blob;
  std::vector<std::uint8_t> blob_data;
  // 'udp-morph': named blob pool, selection mode and per-burst ranges.
  std::string pool;
  UdpMorphMode morph_mode{UdpMorphMode::random};
  bool on_guard_rotate{false};
  std::uint8_t repeats_min{0};
  std::uint8_t repeats_max{0};
  std::uint16_t udp_len_min{0};
  std::uint16_t udp_len_max{0};
  std::uint8_t ttl_min{0};
  std::uint8_t ttl_max{0};
  // 'udp-morph'/'udp-fake': random in-place mutation spans [offset, length].
  std::vector<std::pair<std::uint16_t, std::uint16_t>> mutate_ranges;
  // 'udp-morph': proactive pulse while the flow is active.
  std::uint32_t pulse_ms{0};
  std::uint8_t pulse_count{0};
  // 'udp-morph': probe ICMP Time Exceeded to learn the provider TTL.
  bool auto_ttl{false};
  std::uint8_t auto_ttl_max{7};
  // 'seqovl': prefix payload as hex ("00ff..."); empty means zero-filled.
  std::string pattern;
  // 'fake': SNI to put into the fake ClientHello (source=real-ch).
  std::string sni;
  // 'quic-desync': ALPN of the realistic fake QUIC ClientHello (default h3).
  std::string alpn;
  // 'quic-desync'/'udp-fake': pad fake UDP payload/datagram to this length.
  std::uint16_t udp_len{0};
  // 'fake': where the fake payload comes from: "blob" (template) or "real-ch".
  std::string source;
  // 'fake': keep the real SessionID instead of randomizing it.
  bool dupsid{false};
  // 'udp-fake': emit decoys only for the first datagram of a UDP flow.
  bool first{false};
  // 'fake': delay before the real segments (microseconds), padding inside the
  // fake ClientHello, and explicit TCP flags to set/clear on the fake.
  std::uint32_t delay_us{0};
  std::uint16_t padencap{0};
  std::uint16_t flags_set{0};
  std::uint16_t flags_unset{0};
  // 'wssize'/'mss' rewrite values.
  std::uint16_t window{0};
  std::uint16_t mss{0};
  // Protection layers requested for the fake packet.
  std::vector<Fooling> fool;
};

// A named list of domains and/or IP networks from the [lists] section. External
// `file` entries are expanded at load time (never on the hot path).
struct ListDef {
  std::string name;
  std::vector<std::string> domains;
  std::vector<std::string> nets;
  std::string file;  // original file reference, empty for inline lists
};

// Inclusive destination-port range ("50000-65535" in the config).
struct DportRange {
  std::uint16_t first{0};
  std::uint16_t last{0};
};

struct Strategy {
  std::string name;
  std::vector<std::uint16_t> dports;
  std::vector<DportRange> dport_ranges;
  L7 l7{L7::any};
  // Names of [lists] entries this strategy matches.
  std::vector<std::string> lists;
  // DPI behaviour class: "", "checksum-aware", "reassembling", "stateless", "ech".
  std::string dpi;
  // Direct host patterns: exact or parent-domain match ("example.com" also
  // matches "cdn.example.com"). Empty means "any host".
  std::vector<std::string> hosts;
  std::vector<Step> steps;
};

struct QueueCfg {
  std::uint16_t out{0};
  std::uint16_t in{1};
};

// Voice/rtc watchdog: when outgoing UDP voice packets keep flowing but the
// server stops answering, re-arm the first-only udp-fake once per cooldown.
struct VoiceGuardCfg {
  bool enabled{false};
  std::uint64_t silence_ms{1200};
  std::uint32_t min_packets{8};
  std::uint64_t cooldown_ms{5000};
  std::uint8_t max_rearms{3};
};

// A pool of fake datagrams used by udp-morph. Blobs are loaded at config time.
struct BlobPool {
  std::string name;
  std::vector<std::string> blob_paths;
  std::vector<std::vector<std::uint8_t>> blobs;
  bool inline_blobs{false};  // blobs came from blobs_hex instead of files
  std::vector<std::uint32_t> weights;
  std::uint8_t repeats_min{4};
  std::uint8_t repeats_max{4};
  std::uint16_t udp_len_min{0};
  std::uint16_t udp_len_max{0};
  std::uint8_t ttl_min{0};
  std::uint8_t ttl_max{0};
  // Random in-place mutation ranges: [offset, length] pairs applied to every
  // generated fake copy (e.g. STUN transaction ID and payload bytes).
  std::vector<std::pair<std::uint16_t, std::uint16_t>> mutate;
};

struct Config {
  std::uint32_t schema_version{k_schema_version};
  std::string table{"kestrel"};
  QueueCfg queues{};
  bool fail_open{true};
  std::uint8_t fake_ttl{8};
  VoiceGuardCfg voice_guard{};
  std::vector<BlobPool> blob_pools;
  std::vector<ListDef> lists;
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
