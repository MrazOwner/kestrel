# A/B configs for YouTube-video and Discord-RTC tuning

Lists are shared with `examples/lists/`. Run one at a time:

    sudo ./build/release/kestrel run --config examples/ab/01-tcp-only.toml --log-level=debug

| file | what is tested |
|---|---|
| 01-tcp-only.toml | YouTube over TCP only (QUIC untouched), voice untouched |
| 02-tlsrec-no-fake.toml | split inside hostname (on-path tlsrec is refused, ADR-9) |
| 03-split-fake.toml | YouTube: split + fake (no tlsrec) |
| 04-quic-block.toml | YouTube: QUIC blocked, browser falls back to TCP |
| 05-mss-only.toml | YouTube: MSS clamp only, no payload desync |

Report after each: does the video play; how long Discord voice takes to join RTC.
| 06-split-fake-quicblock.toml | 03 + QUIC blocked for Google nets (Shorts test) |
| 07-disorder-fake.toml | 03 but tail-first disorder instead of split |
| 08-split-midhost-fake.toml | 03 but split inside the SNI hostname (sni+3) |
| d1-discord-tls-voice-passthrough.toml | Discord TLS only; voice UDP not touched |
| d2-discord-tls-voice-ipfrag.toml | Discord TLS + voice/STUN UDP fragmentation |
| d3-voice-only-passthrough.toml | Discord TLS only, no YouTube/other profiles |
| d4-discord-split-fake.toml | Discord uses the YouTube-working `split + fake`, voice untouched |
| y1-youtube-nomss.toml | d4 without the MSS clamp strategy |
| y2-youtube-split-only.toml | d4 with YouTube split only (no fake) |
| 00-passthrough.toml | control: intercept but accept everything (no desync) |
| y3-midhost-split-quicblock.toml | split inside hostname + QUIC blocked (YouTube big-CH fix test) |


## SoundCloud candidates (experimental)

Use one profile at a time. DNS must already be fixed (dnscrypt/DoH), otherwise
`nslookup soundcloud.com` returns the provider's hijacked address.

| file | what is tested |
|---|---|
| sc-01..04-ipfrag*.toml | IP fragmentation ladder (16/32/64/96) |
| sc-05-golden-control.toml | split + disorder control |
| sc-fake-split.toml | 8 fakes with badseq/ts, then split + disorder |
| sc-fake-multisplit.toml | 8 fakes, then 3-way multisplit + disorder |
| sc-fake-seqovl.toml | fakes, split at abs:1, 661-byte seqovl decoy |
| sc-fake-seqovl-quic.toml | the same plus QUIC fake Initial + fragmentation |
| sc-zapret-like.toml | two fake blobs + 3-way multisplit + seqovl + QUIC, closest to the fast zapret recipe |
| sc-quic.toml | TLS via ipfrag, QUIC desync only |

Run in an elevated console, one at a time:

    kestrel.exe config check --config examples\ab\sc-zapret-like.toml
    kestrel.exe run --config examples\ab\sc-zapret-like.toml

Compare in an incognito window with cache disabled: time to first playable
track, seek, and the SoundCloud feed. Report which profile is fastest and
whether any retries appear in the log.
