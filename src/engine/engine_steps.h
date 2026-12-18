#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include <string_view>
#include "configs/cfg_model.h"
#include "engine/engine_plan.h"
#include "packets/pkt.h"

namespace kestrel::engine {

// Turns the structural steps of a strategy (split/disorder) into a plan for the
// first packet of a flow. Phase 4a honours the first structural step only;
// fake/ttl steps are recorded in `plan.reason` as not yet implemented.
[[nodiscard]] bool build_plan(const std::vector<cfg::Step>& steps, const pkt::PktView& first_packet,
                              std::optional<std::size_t> sni_offset, std::uint8_t default_ttl,
                              PendingPlan& plan, std::string_view host = {});

// Resolves udp-morph steps into concrete udp-fake steps for one outgoing
// datagram: chooses the pool blob (random/sequence/weighted, or rotates on a
// voice_guard rearm) and randomizes repeats/udplen/ttl inside the configured
// ranges. `cursor` is per-flow state advanced to the next pool position.
struct UdpMorphResolution {
  std::vector<cfg::Step> steps;
  std::string description;
};

[[nodiscard]] UdpMorphResolution resolve_udp_morph(const std::vector<cfg::Step>& steps,
                                                   const cfg::Config& config, std::uint32_t& cursor,
                                                   bool rearm, std::uint8_t pulse_repeats = 0,
                                                   std::uint8_t auto_ttl = 0);

// Builds one UDP probe datagram (same 5-tuple as `view`, given TTL/payload).
[[nodiscard]] Result<std::vector<std::uint8_t>> build_udp_probe_packet(
    const pkt::PktView& view, std::span<const std::uint8_t> payload, std::uint8_t ttl);

// Multi-split: one plan over the whole reassembled ClientHello.
[[nodiscard]] bool build_stream_plan(const std::vector<cfg::Step>& steps,
                                     const pkt::PktView& first_packet,
                                     std::span<const std::uint8_t> stream,
                                     std::optional<std::size_t> sni_offset, std::size_t sni_len,
                                     std::uint8_t default_ttl, PendingPlan& plan,
                                     std::string_view host = {});

}  // namespace kestrel::engine
