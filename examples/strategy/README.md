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
SoundCloud base now also checks media/CDN hosts (cf-hls-media,
cf-hls-opus-media, cloudfront edges) in addition to the five API hosts. Other
providers can keep the full base untouched or add their own overlay.

## Measurement

Currently only `test_type: tls_handshake` is supported. Autotests send a TLS
ClientHello directly or through a temporary Kestrel and record DNS, TCP and
TLS response times. `udp_stun` and voice databases are rejected until UDP test
types are implemented.

Candidates are staged: one attempt with a short timeout first; the remaining
attempts run only when every test host passed. Baseline and current strategy
use fewer attempts. A candidate is considered better only by success rate and
host coverage first, then by median handshake time with a 5 ms margin.
