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
