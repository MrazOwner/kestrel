#include "desync/fake_guard.h"

#include <cstddef>
#include <cstdint>
#include <string_view>

#include <span>
#include "desync/desync_checksum.h"
#include "packets/pkt.h"

namespace kestrel::desync {

Result<ApprovedFake> make_fake(const pkt::PktView& original, const FakeParams& params,
                               std::string_view sni, std::uint8_t default_ttl,
                               std::span<const std::uint8_t> real_ch) {
  auto fake = build_fake(original, params, sni, default_ttl, real_ch);
  if (!fake) {
    return fake;
  }

  // TTL alone is not treated as a guarantee: force a broken checksum unless a
  // strong server-drop layer was requested.
  if (!params.badsum && !params.badseq && !params.md5sig) {
    std::size_t tcp_offset = original.version == pkt::IpVersion::v4 ? 20u : 40u;
    if (original.version == pkt::IpVersion::v6) {
      // Skip IPv6 extension headers to reach the TCP header.
      for (int step = 0; step < 8 && tcp_offset + 2 <= fake->bytes.size(); ++step) {
        const std::uint8_t next = fake->bytes[tcp_offset];
        if (next == 6) {
          break;
        }
        const std::uint8_t header_len = fake->bytes[tcp_offset + 1];
        tcp_offset += (static_cast<std::size_t>(header_len) + 1) * 8;
      }
    }
    corrupt_tcp_checksum(fake->bytes, tcp_offset);
    fake->layers.append("+auto-badsum");
  }
  return fake;
}

}  // namespace kestrel::desync
