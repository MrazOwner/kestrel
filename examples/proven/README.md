# Proven profiles (confirmed on the real provider)

These files are captured as-is after a successful real-world test. Do not
"clean them up" or merge them with experimental profiles: they are the reference
set every future change is compared against.

## youtube-best.toml (proven 2026-12-12)

- Strategy: TLS only, YouTube host lists, `split(at=midsld) -> disorder(at=midsld)`.
- Result: YouTube opens and plays at full speed (faster than the fastest VPN);
  single split at SNI did not work.
- Run:
  ```bash
  sudo ./build/release/kestrel run --config examples/proven/youtube-best.toml \
    --log-level=info --capture /tmp/yt-best.pcapng 2>&1 | tee /tmp/yt-best.log
  ```

## discord-best.toml (proven 2026-12-12)

- TLS: `multisplit(at=midsld, repeats=3) -> disorder` (RawVeil best.conf recipe).
- Voice: `udp-morph(pool=voice_pool, mode=weighted, on_guard=rotate, first,
  pulse=10s, pulse_count=3, auto_ttl)` on UDP 19294-19344 / 50000-50100, choosing between
  `active_discord` and `stun2` with random repeats/len/ttl and per-copy byte
  mutation; pulse re-arms proactively, guard rotates the pool, auto_ttl probes
  ICMP Time Exceeded (fallback ttl [5, 7]); voice guard tuned to 800ms
  silence / 2s cooldown / 20 rearms; the list includes
  Cloudflare and Google Cloud voice ranges (34.x/35.x).
- STUN: `udp-fake(stun2 x6)` on UDP/443 STUN.
- Voice TCP: `discord_tls` also covers ports 2053, 2083, 2087, 2096, 8443
  used by Discord voice servers.
- Result: Discord launches, messages load, RTC joins in milliseconds.

## soundcloud-best.toml (proven 2026-12-12)

- Strategy: TLS only, SoundCloud host lists, `ipfrag(abs:64)`.
- Result: SoundCloud loads fast (the midsld+disorder recipe was noticeably
  slow here; ipfrag(abs:32) also worked, abs:64 was chosen).
- Run:
  ```bash
  sudo ./build/release/kestrel run --config examples/proven/soundcloud-best.toml \
    --log-level=info --capture /tmp/sc-best.pcapng 2>&1 | tee /tmp/sc-best.log
  ```

## all-best.toml (combined; components proven, combination needs one check)

YouTube + SoundCloud + Discord in one daemon:
YouTube keeps the proven 2-segment midsld+disorder recipe, SoundCloud uses
ipfrag(abs:64), Discord keeps the 3-segment multisplit + voice/STUN udp-fake
recipes, QUIC untouched.
Run:
```bash
sudo ./build/release/kestrel run --config examples/proven/all-best.toml \
  --log-level=info --capture /tmp/all-best.pcapng 2>&1 | tee /tmp/all-best.log
```
