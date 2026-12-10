#pragma once

#include <cstdint>
#include <string>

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
  std::string sni;     // server_name value for the real-ch fake
  bool dupsid{false};  // keep the real SessionID
};

}  // namespace kestrel::desync
