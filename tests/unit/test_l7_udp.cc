#include <cstdint>
#include <vector>

#include "l7/l7_udp.h"
#include "test_framework.h"

TEST(l7_classifies_stun_rtp_and_plain_udp) {
  std::vector<std::uint8_t> stun(20, 0);
  stun[0] = 0x00;
  stun[1] = 0x01;
  stun[4] = 0x21;
  stun[5] = 0x12;
  stun[6] = 0xA4;
  stun[7] = 0x42;
  CHECK(kestrel::l7::classify_udp(stun) == kestrel::l7::Proto::stun);

  std::vector<std::uint8_t> rtp(12, 0);
  rtp[0] = 0x80;  // RTP version 2
  rtp[1] = 0x60;
  CHECK(kestrel::l7::classify_udp(rtp) == kestrel::l7::Proto::rtp);

  const std::vector<std::uint8_t> plain = {0xde, 0xad, 0xbe, 0xef};
  CHECK(kestrel::l7::classify_udp(plain) == kestrel::l7::Proto::udp);
}
