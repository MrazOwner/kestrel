# Changelog

Формат как у Serpantinum: версия — заголовок третьего уровня, ниже по одной
строке на изменение с префиксом типа.

Типы: feat — новая функциональность, fix — исправление, perf — скорость,
docs — документация, chore — служебное, refactor — без изменения поведения.
Scope в скобках — модуль или подсистема.

## Как обновляем версии

- MINOR (0.26.0) — нормальное обновление: новая функциональность или заметное
  изменение поведения.
- PATCH (0.25.1) — только исправления, без новых возможностей.
- MAJOR — несовместимое изменение CLI или контракта конфига.
- Один мелкий фикс версию не поднимает: правки копятся в Unreleased, релиз
  делается, когда набирается что-то значимое.
- Одна строка на изменение, без подробностей и цифр: подробности в git-истории.

### Unreleased

- feat(tui): kestrel-menu prototype with menu, configs, versions/rollback and update screens
- feat(tui): random kestrel sprite per launch from a 4x4 sheet, r to reroll
- feat(art): kitty graphics with half-block fallback
- docs(tools): document the menu prototype
- chore(changelog): keep entries in Serpantinum style

### 0.25.0

- feat(engine): add udp-fake step with blob or pattern payload for Discord RTC
- feat(l7): detect stun and rtp over UDP
- feat(examples): add proven Discord profile with voice and stun fakes
- fix(rtc): slow Discord voice connection, fixed by fake voice datagrams

### 0.24.0

- feat(engine): add multisplit step, combined with disorder and seqovl
- feat(examples): add working Discord profile from best.conf

### 0.23.1

- fix(lab): segment stream plans at 1200 bytes for MTU 1280 paths
- fix(engine): passthrough is no longer counted as a plan failure
- fix(lab): checksum scenarios drop on bad checksum instead of TTL
- fix(stats): count fake packets from the engine, not from the DPI log
- fix(lab): support running under sudo and inside user and net namespaces

### 0.23.0

- feat(engine): seqovl in stream plans with a decoy segment
- feat(lab): seqovl scenarios for string and reassembling modes

### 0.22.0

- feat(split): add sld, midsld and endhost markers with offsets
- fix(split): resolve SLD with public suffixes such as co.uk

### 0.21.2

- fix(engine): split did not build on a large ML-KEM ClientHello, added stream fallback
- fix(lab): reassembling simulator broke on out-of-order segments

### 0.21.1

- fix(engine): refuse tlsrec on the path because it breaks TCP seq
- fix(examples): move examples to length-preserving multisplit recipes

### 0.21.0

- refactor(engine): stream-mode foundation over the whole reassembled ClientHello
- fix(engine): tlsrec covers the full ClientHello instead of the first segment

### 0.20.0

- feat(lab): local DPI lab with client, server and DPI simulator
- feat(lab): domain matrix, netem and MTU 1280 scenarios
- docs(testing): document the lab and expected results

### 0.19.0

- feat(engine): multisplit over the whole stream with reverse order
- feat(split): add sni_mid and host_mid positions
- feat(examples): YouTube and SoundCloud moved to the working recipe

### 0.18.0

- feat(quic): SHA-256, HMAC, HKDF and AES-GCM
- feat(quic): decrypt Initial and extract SNI
- feat(quic): crypto-valid fake Initial
- feat(engine): match QUIC by domain, not only by IP

### 0.17.0

- feat(quic): quic-desync step with fake Initial and IP fragmentation
- feat(config): QUIC steps and datagram matching

### 0.16.0

- feat(steps): add wssize and mss
- feat(config): wildcard domains in lists
- feat(examples): real lists for YouTube, SoundCloud, Discord and MSS

### 0.15.0

- feat(quic): udp and quic l7, port ranges and quic-block
- feat(udp): IP fragmentation and tamper
- feat(lab): QUIC netns stand

### 0.14.0

- feat(cli): add kestrel probe for offline profile checks
- feat(engine): DPI classes for stateless, reassembling, checksum-aware and ech
- feat(fake): delay, padencap and explicit TCP flags

### 0.13.0

- feat(steps): tlsrec and oob
- feat(fake): ts, datanoack, badack and custom pattern
- feat(lab): netns stand for the new techniques

### 0.12.0

- feat(fake): build fake ClientHello from the captured one with SNI rewrite
- feat(lab): confirm the fake never reaches the server

### 0.11.0

- feat(config): schema v2 with TOML, lists and pipeline DSL
- feat(config): domain and network matching
- feat(cli): strategy from a string and config commands

### 0.10.0

- feat(steps): ttl, dup and seqovl
- feat(fake): repeat fake packets

### 0.9.0

- feat(ip): IPv6 fragmentation
- feat(fake): ipid, hopbyhop and hopbyhop2 layers
- feat(shield): filter injected RST and ICMP redirect on ingress
- fix(engine): ECH and no-SNI fallback

### 0.8.0

- feat(capture): annotated pcapng and blackbox without libpcap
- feat(cli): ctl socket and status, dump commands

### 0.7.0

- feat(engine): strategy profile, host fallback, reason codes and counters
- feat(cli): kestrel explain for a single packet without root

### 0.6.1

- feat(docs): flags.txt and a gate that keeps it in sync with the code

### 0.6.0

- refactor(tree): split src into split, desync, l7, packets and nfqueue
- feat(split): IPv4 IP fragmentation
- feat(docs): tree.txt and a gate for the source tree

### 0.5.0

- feat(fake): fake guard with a mandatory server-drop layer
- feat(shield): drop reply RST and ICMP, detect fake leaks
- feat(nft): notrack for fake packets
- fix(asan): use-after-scope in the MD5 option builder
- fix(fake): fake_ttl 0 now inherits the global TTL

### 0.4.0

- feat(split): positions, disorder and MTU segmentation
- feat(engine): drop and raw plans with retransmit replay
- fix(checksum): wrong IPv4 pseudo-header broke every TCP and UDP checksum

### 0.3.0

- feat(l7): TLS ClientHello with SNI and ECH, HTTP Host, stream reassembly
- feat(engine): flow table, strategy matching and hold queue
- fix(nfqueue): hold timeout raised so edge segments are not lost

### 0.2.0

- feat(packets): IPv4, IPv6, TCP and UDP parsing plus packet building
- feat(test): golden fixtures and a GSO probe
- fix(packets): IPv4 total length missing the header
- fix(nfqueue): oversized GSO aggregates crashed the daemon

### 0.1.0

- feat(nft): table manager and ruleset generator
- feat(nfqueue): pass-through with two queues and clean shutdown
- feat(daemon): signalfd loop and systemd notification
- feat(cli): doctor and selftest
- feat(netns): pass-through and crash cleanup tests
- feat(packaging): systemd unit and install scripts
- fix(nfqueue): callback wrote to a freed object

### 0.0.1

- feat(build): CMake presets and strict compiler flags
- feat(cli): command dispatch with stable exit codes
- feat(config): schema v1 with validation and canonical dump
- feat(log): levels, subsystems and json format
- feat(ci): size, layering and format gates
- docs(adr): decision records process
