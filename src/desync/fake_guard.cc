#include "desync/fake_guard.h"

#include <cstddef>
#include <cstdint>
#include <string_view>

#include "desync/desync_checksum.h"
#include "packets/pkt.h"

namespace kestrel::desync {

Result<ApprovedFake> make_fake(const pkt::PktView& original, const FakeParams& params,
                               std::string_view sni, std::uint8_t default_ttl) {
  auto fake = build_fake(original, params, sni, default_ttl);
  if (!fake) {
    return fake;
  }

  // TTL alone is not treated as a guarantee: force a broken checksum unless a
  // strong server-drop layer was requested.
  if (!params.badsum && !params.badseq && !params.md5sig) {
    const std::size_t ip_header = original.version == pkt::IpVersion::v4 ? 20u : 40u;
    corrupt_tcp_checksum(fake->bytes, ip_header);
    fake->layers.append("+auto-badsum");
  }
  return fake;
}

}  // namespace kestrel::desync
