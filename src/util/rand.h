#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace kestrel::rand {

// Cryptographically irrelevant but non-deterministic PRNG. Deterministic
// values (fixed IP IDs, constant payloads) are a DPI fingerprint, so all
// generated packet fields come from here.
[[nodiscard]] std::uint32_t u32();
[[nodiscard]] std::uint16_t u16();
void fill(std::span<std::uint8_t> out);

}  // namespace kestrel::rand
