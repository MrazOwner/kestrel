#pragma once

#include <cstdint>
#include <span>
#include <string_view>

#include "util/result.h"

namespace kestrel::nfq {

enum class IpFamily : std::uint8_t { v4, v6 };

// Raw packet emitter used for all Kestrel-generated packets (fakes and
// replacement segments). Packets carry a mark that keeps them out of our own
// nfqueue chains; the checksum in the buffer is transmitted as-is.
class RawEmitter {
 public:
  RawEmitter() = default;
  ~RawEmitter();
  RawEmitter(const RawEmitter&) = delete;
  RawEmitter& operator=(const RawEmitter&) = delete;
  RawEmitter(RawEmitter&& other) noexcept;
  RawEmitter& operator=(RawEmitter&& other) noexcept;

  // `mark` must match nfq::k_fake_mark so the nft exemption rule applies.
  [[nodiscard]] static Result<RawEmitter> open(std::uint32_t mark);

  [[nodiscard]] Result<void> send(IpFamily family, std::span<const std::uint8_t> packet);

  // Pins egress to one interface; needed when policy routing would pick a
  // different device than the original flow.
  [[nodiscard]] Result<void> bind_egress(unsigned ifindex);

 private:
  void release();
  Result<void> send_v4(std::span<const std::uint8_t> packet);
  Result<void> send_v6(std::span<const std::uint8_t> packet);

  int v4_{-1};
  int v6_{-1};
};

}  // namespace kestrel::nfq
