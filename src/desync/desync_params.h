#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace kestrel::desync {

// Protection layers requested for a fake packet (decoupled from the config
// model so the core layer stays independent of configs/).
struct FakeParams {
  std::uint8_t ttl{0};  // 0 = inherit the global default
  bool badsum{false};
  bool badseq{false};
  bool md5sig{false};
  bool ipid{false};
  bool hopbyhop{false};
  bool hopbyhop2{false};
  // Fake payload source: template blob or the captured real ClientHello.
  bool real_ch{false};
  std::string sni;        // server_name value for the real-ch fake
  bool dupsid{false};     // keep the real SessionID
  bool ts{false};         // add an old TCP timestamp (PAWS drop)
  bool datanoack{false};  // strip the ACK flag
  bool badack{false};     // shift ack_seq backwards
  // Custom payload bytes (fakeopt:fakedsplit-pattern); empty = normal source.
  std::vector<std::uint8_t> pattern;
  std::uint16_t padencap{0};  // padding extension inside the real-ch fake
  std::uint16_t flags_set{0};
  std::uint16_t flags_unset{0};
};

}  // namespace kestrel::desync
