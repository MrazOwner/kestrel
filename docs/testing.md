# Testing

## Unit / static gates

```bash
./scripts/check.sh     # build, size, layering, tree, flags, ctest, clang-format
./scripts/ci.sh        # + ASan/UBSan build + clang-tidy (0 warnings allowed)
```

## DPI lab (`tests/lab/`, run with sudo)

A local "internet" in throwaway network namespaces plus a DPI simulator. The host
network is never touched: kestrel and all rules live inside `klab_c`/`klab_s`,
and everything is removed on exit (`trap` on EXIT/INT/TERM).

```
[klab_c: 10.99.0.1] curl/openssl + kestrel  <->  [klab_s: 10.99.0.2]
                                                  TLS server (SAN: youtube.com,
                                                  googlevideo.com, soundcloud.com,
                                                  discord.com) + UDP sink
                                                  + dpi_sim on prerouting NFQUEUE
```

```bash
sudo ./tests/lab/lab.sh all            # full TLS + domain + QUIC + net matrix
sudo ./tests/lab/lab.sh tls            # TLS/SNI scenarios only
sudo ./tests/lab/lab.sh quic           # QUIC-Initial scenarios
sudo ./tests/lab/lab.sh matrix         # config-vs-DPI over all lab domains
sudo ./tests/lab/lab.sh report         # print the latest summary (no sudo)
sudo ./tests/lab/lab.sh clean          # remove stale namespaces after a crash
sudo ./tests/lab/lab.sh clean-results  # delete tests/lab/results
```

Results: `tests/lab/results/<timestamp>/summary.txt` + `summary.json`
(override with `LAB_RESULTS=... LAB_TMP=...` when the repo is owned by root/sudo).
The `fakes` column is the engine's `fakes_armed` metric, not a DPI log grep.
Logs and pcaps: `tests/lab/tmp/` while running (wiped on exit unless `--keep`).

VPN note: the lab is fully netns-isolated, so a host VPN (WireGuard/OpenVPN/
tailscale interfaces) does not affect lab results. For real-provider checks with
`examples/` the VPN must be disabled: otherwise the VPN itself bypasses the DPI
and the measurements no longer describe the provider.

Safety properties:

- only netns-local interfaces/addrs/nft/tc are modified; host nft/iptables/routes
  are untouched; no system DNS/hosts changes;
- script refuses to start if a host `kestrel` daemon is running or if the lab
  namespaces already exist (they are removed first);
- ctl socket `/tmp/kestrel-0.sock` is removed before/after each run.

DPI simulator modes (`tests/lab/dpi_sim.cc`):

- `none` - pass-through baseline;
- `stateless` - per-packet TLS ClientHello parse (no buffering, no raw match);
- `string` - cheap string-matching DPI: blocked host found anywhere in a packet;
- `reassembling` - passively buffers the TCP stream and drops the packet that
  completes a blocked ClientHello (retransmissions stay blocked); parses the first
  TLS record only, so `tlsrec` record splits are not followed.
Note: on-path `tlsrec` is experimental and requires the initial user namespace
for NFQUEUE packet replacement; it is covered by unit tests and by the
host-side `scripts/tlsrec-host-test.sh` end-to-end script, not by the
user-namespace lab yet.

- the lab also emulates the network path: packets with TTL <= 16 never reach the
  server (`--drop-low-ttl`), so fake packets with low TTL die on the way exactly
  like on a real provider path (in a local veth there are no hops otherwise);
- `checksum` - `--drop-badsum` drops packets with invalid TCP checksum,
  `--require-ts` drops data segments without TCP timestamps;
- `quic_sni` - decrypts QUIC Initial (RFC 9001 keys are public) and blocks
  blacklisted SNI; IP-fragmented datagrams are skipped (stateless model);
- `quic_block` - drops all UDP/443 (tests TCP fallback).

## Scenario expectations

| scenario | DPI | config | expected |
|---|---|---|---|
| baseline_no_kestrel | none | - | TLS ok |
| passthrough_kestrel | none | passthrough.toml | TLS ok (interception is transparent) |
| stateless_split | stateless | split.toml | TLS ok |
| stateless_multisplit | stateless | multisplit.toml | TLS ok |
| string_split | string | split.toml | fail (the second segment starts with the whole hostname) |
| string_multisplit | string | multisplit.toml | TLS ok (midsld cuts break the hostname) |
| reassembling_split | reassembling | split.toml | fail (single split does not defeat reassembly) |
| reassembling_multisplit | reassembling | multisplit.toml | fail |
| string_midsld | string | markers_midsld.toml | TLS ok (SLD split breaks the hostname) |
| string_sld | string | markers_sld.toml | fail (hostname starts at sld) |
| string_endhost | string | markers_endhost.toml | TLS ok (last hostname byte split off) |
| reassembling_midsld | reassembling | markers_midsld.toml | fail |
| string_seqovl | string | seqovl_midsld.toml | TLS ok |
| reassembling_seqovl | reassembling | seqovl_midsld.toml | TLS ok (decoy overlaps the CH start; DPI keeps conflicting bytes) |
| checksum_drops_badsum_fake | checksum | split_fake_badsum.toml | TLS ok, DPI drops the badsum fake (`drop badsum`), no path-TTL drop |
| checksum_md5sig | checksum | md5sig.toml | TLS ok, fake armed but ignored by seq (badseq) |
| quic_baseline_blocked | quic_sni | - | UDP sink receives nothing |
| quic_desync_bypass | quic_sni | quic_desync.toml | UDP sink receives the Initial |
| quic_fakeonly_blocked | quic_sni | quic_fakeonly.toml | sink receives nothing (fake-only does not hide SNI) |
| quic_block_udp443 | quic_block | quic_desync.toml | sink receives nothing |
| quic_realistic_initial | quic_sni | quic_realistic.toml | DPI decrypts the fake Initial (SNI/ALPN/transport parameters), fake is dropped, sink receives exactly the real Initial |
| quic_block_tcp_fallback | quic_block | multisplit.toml | TLS ok |
| udp_fake_delivery | none | udp_fake.toml | real datagram arrives once, engine arms N udp-fake decoys (`fakes_armed`) |
| netem_multisplit | none + 5% loss/10ms/reorder | multisplit.toml | TLS ok |
| mtu1280_multisplit | none, MTU 1280 | multisplit.toml | TLS ok AND `emissions_sent >= 2` (stream chunks are capped at 1200) |
| mtu1280_quic_desync | quic_sni, MTU 1280 | quic_desync.toml | sink receives the Initial |

The full run prints a PASS/FAIL table and writes the same data to
`summary.txt`/`summary.json`; paste `summary.txt` when reporting a lab run.

## Real-network (ground truth) checks

The lab validates behaviour against modelled DPI only. Real provider behaviour is
still measured manually on the user's machine with the shipped `examples/`
profiles (`probe`, `dump --last N`, `status --json`, `--capture out.pcapng`).
