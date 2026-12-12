# Captured fake datagram blobs (udp-fake)

These are captured Discord STUN/RTP datagrams used as decoys by the
`udp-fake` step (same semantics as RawVeil/zapret fake UDP payloads):

- `active_discord.bin` (1200 B): RTP media datagram, used on the Discord voice
  ports 19294-19344 / 50000-50100.
- `stun2.bin` (120 B): STUN binding request used on UDP/443 for Discord STUN.

Decoys are sent with a low TTL so they never reach the Discord media server;
only the DPI sees them.
