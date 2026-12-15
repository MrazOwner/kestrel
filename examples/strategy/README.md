# Strategy databases for kestrel auto

`kestrel auto` reads a JSON database of candidate `do` values for one
`strategy.*` and tests them through a temporary Kestrel.

## Files

- `<target>.json` (for example `soundcloud.json`) is the shared base database.
  It lists `test_hosts`, `test_type`, `attempts`, `timeout_ms` and candidates
  with `id`, `do`, `priority`, `tags`, `notes`.
- `providers/<provider>/<target>.json` is a provider-specific overlay. It may
  contain `disabled` candidate ids, a `priority` object, and extra or overriding
  `candidates`. The base file is never deleted or changed by a provider overlay.
- `providers/<provider>/<base>.results.json` (for example
  `soundcloud.results.json`) is written by auto when `--provider` is used (or
  `--results FILE`). It records baseline, current and every candidate with
  success counts and median time.

Default database lookup checks `examples/strategy/<target>.json`, including a
fallback for `_tls` targets (`soundcloud_tls` -> `soundcloud.json`). Provider
overlay lookup also tries the base database stem.

## Example

```
sudo kestrel auto --config examples/proven/all-best.toml \
  --target strategy.soundcloud_tls \
  --provider intersvyaz --no-apply
```

The provider overlay `providers/intersvyaz/soundcloud.json` contains the
results of the first run: ipfrag/seqovl/light candidates disabled for this
provider and split/disorder/multisplit candidates moved to the top. The
SoundCloud base also checks media/CDN hosts: cf-hls-media, cloudfront edges,
playback.media-streaming.soundcloud.cloud and assets.web.soundcloud.cloud.
The stale cf-hls-opus-media host no longer resolves and was removed; auto
skips unresolvable TLS test hosts with a warning. Other providers can keep the
full base untouched or add their own overlay.

## Measurement

Two `test_type` values are supported:

- `tls_handshake`: send a TLS ClientHello directly or through a temporary
  Kestrel and record DNS, TCP and TLS response times. `test_hosts` are domains.
- `udp_rtc`: send UDP probes and measure RTT/loss. `probe_kind` is `stun`
  (STUN Binding request, e.g. `stun.cloudflare.com:443`) or `discovery`
  (74-byte Discord IP Discovery request). `test_hosts` are `HOST:PORT`
  endpoints; for `discord_voice` it may be empty, because auto detects the
  active voice endpoint from the running call or accepts
  `--rtc-endpoint IP:PORT` on the command line.

For voice testing, join a call first and keep it running. Auto reads
`/proc/net/udp` and conntrack (root) to find the active Discord voice
endpoint, then runs the candidate sweep in the isolated network namespace so
the host Kestrel and call stay untouched. Each attempt sends one probe per
endpoint; candidates are staged and compared by success rate and median RTT.

Candidates are staged: one attempt with a short timeout first; the remaining
attempts run only when every test host passed. Baseline and current strategy
use fewer attempts. A candidate is considered better only by success rate and
host coverage first, then by median handshake time with a 5 ms margin.
