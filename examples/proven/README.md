# Proven profiles (confirmed on the real provider)

These files are captured **as-is** after a successful real-world test. Do not
"clean them up" or merge them with experimental profiles: they are the reference
set we compare every future change against.

## youtube-best.toml

- Date: 2026-12-12
- Origin: `examples/ab/11-yt-midsld-disorder.toml`
- Run command:

  ```bash
  sudo ./build/release/kestrel run --config examples/proven/youtube-best.toml \
    --log-level=info --capture /tmp/yt-best.pcapng 2>&1 | tee /tmp/yt-best.log
  ```

- Strategy: TLS only, YouTube host lists (`youtube`, `googlevideo`,
  `youtube_user`), `split(at=midsld) -> disorder(at=midsld)`.
- Result on the provider: YouTube works, page/video load at full speed
  (faster than the fastest VPN available to the user). The single-split
  `10-yt-split-sni.toml` did NOT work; `12-yt-midsld-seqovl12.toml` was not
  needed for this result.
- Notes: no fake packets in this profile; no Discord/SoundCloud/QUIC rules.

## all-best.toml (hypothesis, not yet proven)

Combined profile built by copying the proven YouTube strategy unchanged and
applying the same `split(at=midsld) -> disorder(at=midsld)` recipe to
SoundCloud and Discord TLS/gateway/CDN. QUIC and Discord voice (UDP/WebRTC)
are intentionally untouched. To be validated on the provider before it can be
called proven.

## discord-best.toml (proven for Discord startup/messages)

- Date: 2026-12-12
- Origin: `examples/ab/ds3-tls-multisplit3.toml`
- TLS recipe from RawVeil best.conf: `multisplit(at=midsld, repeats=3) -> disorder`.
- Confirmed by the user: Discord launches and messages work (voice/RTC still
  needed its own fix).
