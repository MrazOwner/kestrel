# Changelog

Формат: [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/).
Версии: `MAJOR.MINOR.PATCH`; до v1.0 контракт конфига версионируется отдельно
(`schema_version`).

## [0.25.0] - 2026-12-12

### Добавлено (UDP-fake для Discord RTC, из RawVeil best.conf)

- Шаг `udp-fake(blob=<file>, repeats=N)` (или `pattern=<hex>`): N fake
  датаграмм с захваченным payload, низким TTL и тем же 5-tuple, затем
  настоящая датаграмма (replace_original). Блоб грузится при разборе конфига.
- `l7 = "stun" | "rtp"`: детект STUN (magic cookie 0x2112A442) и RTP (v2),
  чтобы UDP/443 STUN не путался с QUIC; `l7 = udp` покрывает stun/rtp.
- nft: UDP-очередь создаётся и для stun/rtp-стратегий.
- `examples/blobs/`: active_discord.bin (RTP 1200B) и stun2.bin (STUN 120B).
- `examples/ab/ds3-tls-multisplit3-voice-fake.toml`: Discord TLS как в best.conf
  + voice fake на 19294-19344/50000-50100 + stun fake на UDP/443.
- Lab: сценарий `udp_fake_delivery` — реальный датаграм приходит один раз,
  движок армит N fake (fakes_armed). Lab: 32/32 PASS.
- Тестов 225 (+2: STUN/RTP классификация, udp-fake план).
- `examples/proven/discord-best.toml` — подтверждённый рабочий Discord TLS
  (multisplit midsld segments=3 reverse).

## [0.24.0] - 2026-12-12

### Добавлено (multisplit segments, из RawVeil best.conf)

- Новый шаг `multisplit(at=<маркер>, repeats=N)`: первый разрез по маркеру,
  остаток CH делится равномерно на N-1 частей (N=2..8) — семантика
  `strategy=multisplit, split_sni=..., segments=N` из best.conf.
- Работает в stream-плане по всему reassembled ClientHello, комбинируется с
  `disorder` (reverse) и `seqovl`.
- `examples/ab/ds3-tls-multisplit3.toml` — Discord TLS ровно как в best.conf:
  `multisplit(at=midsld, repeats=3) -> disorder`; voice passthrough
  (порты 19294-19344, 50000-50100 из best.conf).
- Тестов 223 (+1: три сегмента, reverse-порядок, побайтовое покрытие CH).

### TODO (следующий шаг, из best.conf)

- UDP-fake для RTC: блобы `active_discord` ×6 на 19294-19344/50000-50100 и
  `stun2` ×6 на UDP/443 + STUN/RTP-детект — нужен новый шаг `udp-fake(blob, repeats)`.

## [0.23.1] - 2026-12-12

### Исправлено (лабораторные искажения, без новых техник)

- Stream-планы режут поток по 1200 байт (IPv6-min MTU 1280): `mtu1280_multisplit`
  давал `emissions_sent=1` и откат; теперь 5 сегментов, lab проверяет минимум.
- `passthrough` (terminal accept) больше не считается `plan_failures`.
- `checksum_*` сценарии: отключён path-TTL (`LOW_TTL=-1`), fake получает `badseq`,
  DPI дропает по **L4-сумме** (`drop badsum`), а не по TTL.
- Счётчик `fakes` в summary берётся из движка (`fakes_armed`, включая stream/fake
  планы), а не из grep DPI-лога.
- `LAB_TMP`/`LAB_RESULTS` переопределяют рабочие каталоги (смешанные sudo/не-sudo,
  запуск в user+net namespace).
- Проверено: `./scripts/check.sh` зелёный; `lab all` — 31/31 PASS.

## [0.23.0] - 2026-12-12

### Добавлено (P0, шаг 2: seqovl + multisplit)

- Stream-план поддерживает `seqovl(overlap=N)`: decoy-сегмент с seq = base-N,
  длиной 2N (префикс + перекрытие начала ClientHello), TTL `fake_ttl` и битой
  чексуммой — DPI видит конфликтующие байты на реальных seq, сервер decoy не
  принимает, реальный поток остаётся байт-в-байт.
- Комбинируется с multisplit/disorder в одном плане; reason содержит
  `seqovl=N`.
- Lab: `string_seqovl` и `reassembling_seqovl`; симулятор теперь «видит» low-TTL
  пакеты до их смерти по пути и использует first-write-wins для перекрытий.
- Тестов 220 (+1: decoy seq/TTL/размер и полное покрытие CH реальным потоком).

## [0.22.0] - 2026-12-12

### Добавлено (P0, шаг 1: маркеры позиций)

- Новые позиции разрезов: `sld`, `sld±N`, `midsld`, `midsld±N`, `endhost`,
  `endhost±N` (рецепт best.conf: `split_sni=midsld`, `sld+3`, `endhost-1`).
- SLD определяется с учётом составных публичных суффиксов (`co.uk`, `com.au`,
  `co.jp` и т.п.); односоставный хост считается SLD целиком.
- Имя хоста прокинуто через plan builder'ы, поэтому маркеры работают и в
  stream-плане (ML-KEM CH), и в legacy-пути.
- Lab: +4 сценария (`string_midsld`, `string_sld`, `string_endhost`,
  `reassembling_midsld`).
- Тестов 219 (+3: резолв маркеров, midsld split не оставляет целого hostname,
  endhost-1 split).

## [0.21.2] - 2026-12-12

### Исправлено (ML-KEM ClientHello, второй слой)

- Одиночный `split` на современном ClientHello не строился вовсе: SNI находится
  на смещении ~1.5 КБ, дальше первого TCP-сегмента (`plan_failures`). Добавлен
  **stream fallback**: если legacy-план по первому пакету не строится, план
  собирается по всему reassembled ClientHello (drop всех сегментов CH, emissions
  покрывают поток, ретрансмиты переигрывают сохранённый план).
- Лабораторный reassembling-симулятор теперь переживает сегменты, приходящие в
  обратном порядке (сдвиг буфера при seq ниже base) — иначе он «не решал» и
  пропускал заблокированный CH.
- Тестов 216, CI зелёный.

## [0.21.1] - 2026-12-12

### Исправлено (ADR-9: on-path tlsrec запрещён)

- `tlsrec` больше не применяется на пути: split TLS-записи добавляет 5 байт,
  из-за чего `rcv_nxt` сервера уезжает, а клиент шлёт со своим seq — первые байты
  следующего клиентского сегмента съедаются как дубль. Подтверждено против
  реального TLS-стека и в лаборатории. Теперь движок **отказывается строить план**
  (`not usable on-path`), трафик проходит нетронутым.
- `dpi="reassembling"` больше не подменяет split на tlsrec (тихая замена убрана).
- Убраны tlsrec-сценарий лабы, netns-ожидание двух записей (теперь: поток равен
  отправленному), примеры переведены на length-preserving multisplit.
- ADR-9 в `docs/decisions/README.md`.

## [0.21.0] - 2026-12-12

### Изменено (P0, шаг 0: stream-mode foundation)

- `tlsrec` теперь режет **весь reassembled ClientHello**, а не только первый
  TCP-сегмент: современные CH (ML-KEM, ~1.6 КБ) занимают 2+ сегмента, и старый
  путь вообще не строил план (plan_failures) на реальном трафике.
- План stream-режима покрывает превращённый поток двумя валидными TLS-записями;
  исходный CH дропается целиком, ретрансмиты переигрывают сохранённые emissions.
- Lab: метрики больше не «протекают» из предыдущего сценария, когда kestrel не
  запускается (baseline/passthrough).
- Тестов 216 (+1: tlsrec по двум сегментам, проверка реконструкции двух записей).

## [0.20.0] - 2026-12-12

### Добавлено (локальная DPI-лаборатория)

- `tests/lab/lab.sh` — netns-only стенд «клиент + сервер + DPI-симулятор»,
  автоочистка через trap, хост-сеть не трогается; команды all/tls/quic/matrix/
  report/clean/clean-results, `--keep` для отладки.
- `tests/lab/dpi_sim.cc` — тестовый DPI на ingress NFQUEUE: stateless-парсинг
  ClientHello, reassembling-поток, checksum-aware (badsum/без TS), RST-модель,
  QUIC-Initial расшифровка по RFC 9001 и блок по SNI, quic_block.
- `tests/lab/quic_probe.cc` — крипто-валидный QUIC-клиент для сценариев;
  `tests/lab/quic_sink.py` — UDP-приёмник с логом.
- `tests/lab/scenarios/*.toml` — конфиги для матрицы (split, multisplit,
  tlsrec, md5sig, fake badsum, quic-desync, passthrough).
- TLS-сервер с SAN на youtube.com/googlevideo.com/soundcloud.com/discord.com;
  сценарии domain-матрицы, QUIC, netem (5% loss/10ms/reorder), MTU 1280.
- `docs/testing.md` — описание лаборатории и таблица ожидаемых результатов.

## [0.19.0] - 2026-12-11

### Добавлено (multisplit + reverse, как в best.conf)

- Мультиразрез: стратегия может содержать несколько `split` и `disorder`; план
  строится по **всему reassembled ClientHello** (а не по первому TCP-сегменту),
  все исходные сегменты CH дропаются, emissions покрывают весь CH и нарезаются
  ≤ MSS. Ретрансмиты внутри CH переигрывают сохранённый план.
- `disorder` без позиции = reverse (split_reverse=1), с позицией = tail-first.
- Новые позиции: `sni_mid`, `host_mid`, `sni_mid±N` (midsld).
- `examples/kestrel.toml`: YouTube и SoundCloud переведены на рабочий рецепт
  `multisplit + reverse` (SoundCloud: `split_sni=midsld, segments=3, split_reverse=1`).
- Тестов 215 (+1: двухсегментный CH, reverse-порядок, покрытие байтов).

## [0.18.0] - 2026-12-11

### Добавлено (QUIC crypto, этап 2)

- `crypto/`: SHA-256 + HMAC-SHA256, HKDF (Extract/Expand/Expand-Label), AES-128-GCM
  (+ AES-ECB для header protection). Проверено векторами RFC 4231/5869, FIPS-197,
  NIST GCM и RFC 9001 A.1.
- `quic/quic_crypto.cc`: вывод client Initial-ключей из DCID, снятие header protection,
  AEAD-decrypt Initial, сборка CRYPTO frames и разбор ClientHello → **SNI**.
- `quic-desync` теперь строит **крипто-валидный fake Initial**: собственный случайный
  DCID/SCID, ключи из этого DCID, настоящий TLS ClientHello с выбранным (`sni=`) или
  захваченным SNI, padding до 1200 байт, header protection; fake уходит с низким TTL и
  битой UDP-чексуммой. При неудаче crypto-сборки — fallback на fake с реальным заголовком.
- Pipeline: QUIC Initial расшифровывается и матчится по доменным спискам (SNI), а не только
  по IP; фейки получают этот SNI автоматически.
- Пример `examples/kestrel.toml`: youtube_quic по доменам + nets-fallback для ECH.
- Тестов 213 (+5: крипто-векторы, keys RFC 9001, roundtrip fake→decrypt→SNI, битый Initial,
  pipeline SNI-матчинг).

### Изменено

- `docs/flags.txt`: добавлены `quic:crypto`, `quic:initial-sni`, `quic:fake-initial` (done);
  `quic:udplen` — planned.

## [0.17.0] - 2026-12-11

### Добавлено (продвинутый QUIC, этап 1)

- `quic/quic.cc`: разбор QUIC v1 Initial (long header, version, DCID/SCID, token,
  length varint) и сборка decoy Initial: заголовок/CID сохраняются, payload
  заполняется pattern-байтами или рандомом; размер ограничен MTU (иначе fake
  пропускается, а не ломает план).
- `step:quic-desync(fake_ttl, repeats, at, pattern)`: N fake Initial-датаграмм
  (низкий TTL, битая UDP-чексумма) + IP-фрагментация настоящего Initial
  (`at=abs:N`); оригинал дропается, сервер собирает датаграмму, DPI видит
  фейки и фрагменты.
- Поддержка QUIC-блобов через `pattern=` (hex) для fake Initial.
- Конфиг/DSL/валидация/schema обновлены; `flags.txt`: `quic-desync` done.
- Тестов 203 (+4: парсер Initial, fake, отказы, план из фейков и фрагментов).

### Изменено

- `docs/flags.txt`: 38 флагов done.
- ADR-8: описан этап 1 QUIC; расшифровка Initial и SNI-матчинг — следующий этап.

## [0.16.0] - 2026-12-10

### Добавлено (закрытие базы техник)

- `step:wssize(window=N)`: перепись TCP window реального пакета (v4/v6) с
  пересчётом чексумм.
- `step:mss(mss=N)`: перепись MSS-опции в SYN (или вставка новой, с ростом
  заголовка и исправлением IP/TCP длин) — работает на payloadless SYN-пути
  pipeline.
- Поддержка wildcard-доменов в списках: `*.youtube.com`, `rr*.googlevideo.com`,
  `soundcloud.*` (glob-матчинг, регистронезависимый); списки из старых конфигов
  подходят без правок.
- `examples/kestrel.toml` + `examples/lists/*` на реальных списках пользователя:
  Discord (TLS + голос UDP), YouTube (TLS + QUIC через `ipfrag`, без `quic-block`),
  SoundCloud, broad-список, fallback; MSS-профиль.
- Тестов 198 (+4: rewrite window/MSS, plan builders, SYN-path).

### Изменено

- `docs/flags.txt`: `wssize`, `mss` → done. **Все 37 флагов done, 0 planned**
  (не-QUIC база и QUIC-MVP закрыты).
- README: раздел «Примеры и запуск» с командами и логами.

## [0.15.0] - 2026-12-10

### Добавлено (фаза 7 MVP: QUIC)

- `l7 = "quic" | "udp"`: UDP-стратегии; матчинг по dports/спискам IP, домены для UDP
  не матчатся (SNI зашифрован).
- Диапазоны портов в конфиге: `dports = ["50000-65535", 443]`.
- `quic-block` — терминальный дроп UDP-датаграмм к матч-портам; клиент уходит на TCP,
  где применяются TLS-профили. Счётчик `blocked`, reason `blocked`.
- UDP-`ipfrag`: IP-фрагментация работает и для UDP (v4/v6), датаграмма
  восстанавливается сервером.
- `tamper(at=...)` — порча одного байта payload (UDP/TCP): сервер дропает, DPI видит.
- nftables: UDP-очередь для quic/udp-стратегий (с диапазонами), CLI/config/dump/schema
  обновлены.
- Новый netns-стенд `quic`: block (сервер не получает), ipfrag (датаграмма совпадает),
  tamper (сервер дропает план подтверждён в логе).
- Тестов 194 (+6), ctest 13 наборов; ADR-8.

### Изменено

- `docs/flags.txt`: `tamper`, `quic-block` → done; осталось 2 planned (`wssize`, `mss`).
- `tools/flagscheck.py`: имена с `_` и `-` считаются эквивалентными (quic_block/quic-block).

## [0.14.0] - 2026-12-10

### Добавлено (фаза 6f: probe, DPI-классы, мелкие fake-опции)

- `kestrel probe --host H [--port N] [--ip A.B.C.D] [--json] [--config FILE]`:
  офлайн-проверка профиля — синтетический ClientHello для хоста прогоняется через
  движок, печатаются выбранная стратегия, reason и план. Без сети и root.
- Классы DPI (`dpi=` у стратегии):
  - `checksum-aware` — badsum заменяется на TCP MD5 (DPI проверяет чексумму);
  - `reassembling` — split/disorder автоматически заменяется на tlsrec;
  - `stateless` — fake не отправляется (остаётся только структурный десинк);
  - `ech` — стратегия матчится только для ECH-потоков.
- Fake-опции: `delay=us` (пауза между fake и реальными сегментами, лимит 50 мс),
  `padencap=N` (padding-расширение внутри real-ch fake), `set=...`/`unset=...`
  (явные TCP-флаги на fake).
- Валидация/dump/schema для новых полей; `probe` в CLI.
- Тестов 188 (+7), ctest 12 наборов, CLI-кейсы probe.

### Изменено

- `docs/flags.txt`: `delay`, `padencap`, `tcp-flags`, все 4 DPI-класса → done;
  осталось 4 planned (`wssize`, `mss`, `tamper`, `quic-block`).
- `docs/tree.txt`: `desync_fooling` → merged (DPI-логика в engine), `cmd_probe` done.

## [0.13.0] - 2026-12-10

### Добавлено (фаза 6e: оставшиеся техники)

- `step:tlsrec`: ClientHello режется на две валидные TLS-записи (пересчёт обеих
  длин, seq второго сегмента сдвинут на +5 байт заголовка); реальный TLS-стек
  принимает поток — проверяется netns-стендом.
- `step:oob`: 1 байт вне окна (`seq = seq-1`) с флагом URG и urgent pointer;
  сервер отбрасывает старый байт, поток остаётся валидным.
- Слои fake: `ts` (TCP timestamp назад на 600000 — PAWS-дроп у сервера),
  `datanoack` (снять ACK), `badack` (сдвиг ack_seq на -10000);
  `fakeopt:fakedsplit-pattern` — кастомный hex-payload fake (`pattern=`).
- `pkt_tcp`: парсинг TSval/TSecr, сборка urgent pointer; `BuildSpec.urgent`.
- Новый netns-стенд `techniques`: три конфига подряд на loopback —
  tlsrec (сервер собирает исходный handshake из двух записей), oob (поток
  совпадает побайтно), fake (на проводе нет ACK-флага и есть TS-опция, сервер
  получает реальный ClientHello).
- Тестов 181 (+8), ctest 12 наборов.

### Изменено

- `docs/flags.txt`: `tlsrec`, `oob`, `ts`, `datanoack`, `badack`,
  `fakedsplit-pattern` → done; осталось 11 planned (`wssize`, `mss`, `tamper`,
  `quic-block`, `delay`, `padencap`, `tcp-flags`, 4 класса DPI).

## [0.12.0] - 2026-12-10

### Добавлено (фаза 6d: fake из реального ClientHello)

- `l7/l7_tls_build.cc`: сборка fake ClientHello из перехваченного:
  ClientRandom всегда рандомизируется, SessionID — если не `dupsid`; SNI
  подменяется с пересчётом Record/Handshake/Extensions/SNI-длин и жёсткой
  проверкой границ; результат повторно валидируется парсером. ECH-расширение
  сохраняется, при отсутствии SNI-расширения фейк не строится.
- `fake` step: `source="blob"|"real-ch"`, `sni="host"`, `dupsid`; real-ch fake
  получает полный reassembled ClientHello из потока; слой `real-ch` в логах.
- Валидация: `source/sni/dupsid` только у `fake`; `sni`/`dupsid` требуют
  `source=real-ch`; `fake_ttl`/fooling-слои работают как раньше (guard гарантирует
  server-drop слой).
- Новый netns-стенд `fake-real-ch`: daemon из v2-конфига собирает fake из реального
  CH с `sni=fake.example`, AF_PACKET показывает в фейке SNI `fake.example`, сервер
  фейк не получает, реальный поток доставляется split-сегментами.
- Захват в тестах теперь сохраняет payload-hex; верификатор парсит ClientHello SNI.
- Тестов 173 (+6), ctest 11 наборов.

### Изменено

- `docs/flags.txt`: `fakeopt:source`, `fakeopt:dupsid`, `fakeopt:sni` → done;
  осталось 17 planned.
- ADR-7: ограничение real-ch снято (реализовано), текст обновлён.

## [0.11.0] - 2026-12-10

### Добавлено (фаза 6c: конфиг v2, ADR-7)

- Новый контракт `schema_version = 2`: TOML с `[lists]` (инлайн-домены, IP/CIDR,
  `{ file = "..." }`), `[strategy.<name>]` и pipeline-DSL `do`:
  `fake(ttl=4, sni='google.com', fool=badsum+md5sig) -> tlsrec(at=sni) -> disorder(sni+1)`.
- `configs/cfg_toml.cc`: парсер TOML-подмножества (top-level ключи, таблицы, массивы,
  inline `{file=...}`), загрузка списков-файлов на этапе компиляции (лимиты 8 МиБ/
  200k строк, `#`-комментарии), ошибки `file:line:col`, отказ v1 с миграционным
  сообщением. Относительные пути — от директории конфига.
- `configs/cfg_do.cc`: DSL-парсер с точными смещениями ошибок, именованными
  аргументами, позиционным `at` (`split(sni+1)`), `fool=a+b`, кавычками;
  обратная сериализация для канонического dump.
- `configs/cfg_match.cc`: компиляция списков в матчеры без аллокаций на пакет —
  домены (lowercase, сортировка, суффиксный бинарный поиск) и сети (группы по
  префиксу, маска + бинарный поиск). Приоритет: домены при известном SNI, IP/CIDR —
  только при пустом host (ECH/no-SNI).
- CLI: `--config PATH` (или `KESTREL_CONFIG`), `--do`/`-s "..."` — стратегия из DSL
  без файла; `config check|print` читают файл; `run --dry-run` печатает v2 TOML.
- `config print` — обратимый канонический dump v2 (проверяется round-trip тестом);
  `config schema --json` обновлён под v2.
- Фикстуры `tests/fixtures/config/` (+список-файл) и тесты: парсер, DSL, списки,
  матчинг, ошибки с позицией, миграция v1, round-trip.
- Тестов 167, ctest 10 наборов.

### Изменено

- `fakeopt:source=real-ch`, `sni`, `dupsid` принимаются синтаксисом, но валидация
  явно отклоняет `real-ch` до этапа 2 (реализация fake из реального ClientHello).
- `reload`/`netmon` остаются planned; ADR-5 дополнен ADR-7, architecture §9 обновлён.

## [0.10.0] - 2026-12-10

### Добавлено (фаза 6b: техники)

- `step:ttl` — переписывает hop limit реального пакета без fake (v4/v6), оригинал
  дропается; значение из шага или глобального `fake_ttl` (`0` = inherit).
- `step:dup` — N копий сегмента: N-1 с TTL=1 (DPI видит дубликаты, сервер — нет),
  последняя нормальная.
- `step:seqovl` — prefix-сегмент с `seq = seq - overlap` и decoy-payload
  (`pattern` hex, иначе нули), затем реальный payload; сервер отбрасывает старые
  данные, DPI теряет поток.
- `fakeopt:repeats` — повтор fake N раз в одном плане.
- Конфиг: аддитивные поля `overlap`, `pattern`, `repeats` у шага; валидация
  (`overlap 1..1024`, hex-паттерн, `repeats 0..16`, `at` запрещён у ttl/dup/seqovl).
- Новые шаги в схеме: `dup`, `seqovl`; dump text/json и schema обновлены.
- Тестов 158 (+6): engine_steps (ttl/dup/seqovl), fake repeats, валидация.

### Изменено

- `docs/flags.txt`: `ttl`, `dup`, `seqovl`, `fakeopt:repeats` переведены в `done`
  (фаза 6); осталось 19 planned.
- `docs/tree.txt`: `desync_dup`, `desync_seqovl` переведены из planned в done.

## [0.9.0] - 2026-12-10

### Добавлено (фаза 6a: IPv6 и ответный фильтр)

- `ipfrag` теперь работает и для IPv6: Fragment header (next header 44), 8-байтовая
  граница, общий identification, корректные M/offset; disorder-порядок.
- Слои fake: `ipid` (IPv4 ID повторяет seq клиента), `hopbyhop` (IPv6 hop-by-hop
  перед TCP), `hopbyhop2` (hop-by-hop + destination options) в `desync_ipopt`.
  Guard по-прежнему требует сильный server-drop слой (auto-badsum) и теперь
  корректно находит TCP-заголовок за extension-заголовками.
- Ответный фильтр: инжектированные RST (битая чексумма или payload) и ICMP
  redirect (v4 type 5 / v6 nd-redirect) дропаются на ingress; счётчики
  `filtered_rst`/`filtered_redirect`, reason codes `injected_rst`/`injected_redirect`.
  `util/checksum::tcp_checksum_valid` для v4/v6 без аллокаций.
- ECH/no-SNI fallback: стратегии с `hosts` больше не матчатся при пустом хосте —
  профиль выбирает host-less стратегию вместо отказа обхода.
- nftables: ingress-правила для ICMP/ICMPv6 redirect.
- Тестов 152 (+8), netns 7 наборов.

### Изменено

- `docs/flags.txt`: `ipfrag` помечен как IPv4+IPv6 (фаза 6), `ipid`/`hopbyhop`/
  `hopbyhop2` переведены в `done`; фазы оставшихся техник приведены к 6
  (раньше стояли 5, хотя они не реализованы).

## [0.8.0] - 2026-12-10

### Добавлено (фаза 5b: диагностика)

- `capture/`: минимальный pcapng-писатель без libpcap (LINKTYPE_RAW, EPB с
  комментарием на пакет), blackbox-кольцо с JSONL-дампом, политика захвата и
  формирование аннотаций `dir/reason/flow/host/strategy/emissions`.
- `run --capture FILE [--capture-ring N] [--capture-only-decisions]`: пишет
  аннотированный pcapng буферами между батчами nfqueue; blackbox в памяти,
  SIGUSR2 выгружает `<FILE>.blackbox.jsonl`; файл дописывается при остановке.
- `app/ctl`: unix-сокет (0600, путь из `KESTREL_SOCKET`/`XDG_RUNTIME_DIR`/`/tmp`),
  команды `status`, `status json`, `stats`, `dump [N] [json]`.
- CLI: `kestrel status [--json]`, `kestrel dump [--last N] [--json]` — живое
  состояние и последние решения без root.
- HTTP: `parse_http_host` возвращает offset хоста, поэтому `at="host"` работает
  и для HTTP-стратегий (раньше только TLS SNI).
- netns-тест `ctl`: daemon + status/dump + SIGUSR2 blackbox + проверка pcapng
  magic — без root.
- Тестов 143 (+4 capture) и 10 ctest-наборов.

### Изменено

- `docs/tree.txt`: capture/, ctl, cmd_status/cmd_dump переведены в `done`;
  `reload` перенесён в v1.1 (нужны конфиг-файлы), `netmon`/`state_lock` — в фазу 6,
  `ctl_proto` — merged (протокол текстовый, внутри ctl.cc); объяснено в
  architecture.md §13.1.

## [0.7.0] - 2026-12-10

### Добавлено (фаза 5a: движок решений)

- `engine_strategy`: конфиг компилируется в `Profile` (`CompiledStrategy`), матчинг
  по l7/порту/host без повторного разбора строк; список кандидатов для fallback.
- `engine_fallback`: per-host память стратегий — после видимого провала следующее
  соединение к тому же хосту стартует со следующего кандидата; backoff с потолком,
  сброс после успеха (сервер прислал данные).
- `engine_watch`: классификация входящих пакетов на сигналы success/failure (data/RST).
- `reason.h`: стабильный словарь reason codes + hint'ы («почему не обошлось»).
- `engine_stats`: единый `Stats` и форматирование счётчиков для логов.
- `engine_explain`: `Explanation` (flow/host/strategy/emissions/detail), text/JSON
  формат и ring последних решений.
- CLI: `kestrel explain (--hex DATA | --packet FILE) [--json]` — прогон одного
  IP-пакета через движок без root с человекочитаемым объяснением; принимает
  golden-фикстуры как файлы.
- `util/str::parse_hex` для пакетов/фикстур.
- Pipeline: решения записываются в explain-ring; RST/ICMP/утечка переводят хост на
  следующую стратегию; успех сбрасывает счётчик провалов.
- Тестов 139 (+20): профиль, fallback, watch, explain, pipeline-fallback, parse_hex.

## [0.6.1] - 2026-12-10

### Добавлено

- `docs/flags.txt` — второй источник правды: все техники обхода (`step:`), защитные
  слои fake (`fool:`), опции построения fake (`fakeopt:`) и классы DPI (`dpi:`)
  со статусами `done|planned`, фазой, параметрами, описанием и файлом реализации.
- `tools/flagscheck.py` + гейт в `scripts/check.sh`: enum'ы `StepKind`/`Fooling`
  обязаны совпадать с `docs/flags.txt` (нельзя добавить технику в код и забыть
  документ, и наоборот); файлы реализаций `done`-флагов обязаны существовать.
- README: раздел «Флаги обхода» с таблицей реализованного и запланированного.

## [0.6.0] - 2026-12-10

### Изменено (приведение дерева к архитектуре, поведение не менялось)

- `split/` разделён по концептам, как в плане: `split.h` (контракт), `split.cc`
  (диспатч), `split_offsets.cc` (позиции), `split_tcp.cc` (сегментация),
  `split_disorder.cc` (порядок), `split_ip.cc` (IPv4-фрагментация).
- Добавлена техника `ipfrag` (`StepKind::ipfrag`): две IPv4-фрагменты с корректными
  offset/MF/чексуммами; IPv6-фрагментация — фаза 6.
- `desync/` разделён: `desync_params.h`, `desync_fake.cc` (сборка), `desync_ttl.cc`,
  `desync_seq.cc`, `desync_checksum.cc`, `desync_md5.cc`; `fake_guard` остался
  единственными воротами и оркестрирует техники.
- `l7/`: HTTP-парсер вынесен в `l7_http.cc`, тело ClientHello — в `l7_tls_ch.cc`.
- `packets/pkt.cc` → `packets/pkt_parse.cc`; `nfqueue/nfq_loop.cc` и
  `nfqueue/nfq_verdict.cc` выделены из `nfq.cc`; `queue_stats` →
  `nfq_queue_stats`.
- `nfqueue/shield` официально переехал в `engine/engine_shield` (правило слоёв).

### Добавлено

- `docs/tree.txt` — каноническое дерево `src/` со статусами `done|planned|merged`
  и фазами.
- `tools/treecheck.py` + гейт в `scripts/check.sh`: в `src/` не может появиться файл
  вне дерева; `done` обязан существовать; `planned/merged` не должен существовать.
- Правило процесса в `docs/architecture.md` §13: изменение дерева = правка
  `docs/tree.txt` + раздела архитектуры + CHANGELOG в том же коммите.

## [0.5.0] - 2026-12-10

### Добавлено

- `fake_guard`: единственные ворота фейков. Параметры отвязаны от конфига
  (`FakeParams`), слои: hop-limit (глобальный `fake_ttl` или шаговый, 0 = inherit),
  битая L4-сумма, out-of-window seq, TCP MD5 option. TTL-only запрещён: guard
  автоматически добавляет badsum. TLS-блоб генерируется шаблоном (SNI, рандом).
- `engine_shield`: ожидания фейков; дроп входящих RST и ICMP (включая ICMP с
  цитатой нашего фейка, разбор quoted-пакета) на время окна; детектор утечки по ACK.
- Pipeline: фейк идёт первым в emissions (до split-сегментов), arm shield,
  обработка входящих для shield/leak, счётчики `fakes_armed/shield_drops/fake_leaks`.
- nftables: raw-output цепочка `notrack` для пакетов с mark — conntrack не
  загрязняется фейками с тем же 5-tuple.
- Главный netns-стенд `fake-not-delivered`: три namespace (client — router — server),
  AF_PACKET-захват на обеих сторонах, TTL=1 у фейка; проверяется, что фейк виден
  до роутера и отсутствует у сервера, а split-сегменты доставляют hello.
- Помощники стенда: `capture.py`, `client.py`, `server.py`, `verify_fake.py`.
- Юнит-тестов 115 (+ фейки, щит).

### Исправлено

- ASan поймал stack-use-after-scope: `span` на локальный массив MD5-опции жил
  дольше массива — массив поднят в область функции.
- Гейт слоёв: `desync` больше не зависит от `configs/` (FakeParams), `util/rand`
  не тянет POSIX-заголовки (энтропия из chrono, не для криптографии).
- Step `fake_ttl = 0` теперь означает «наследовать глобальный» — CLI `--fake-ttl`
  реально управляет фейком.
- `split.sh` и верификатор учитывают, что в стратегии появился fake (фильтр по
  валидной чексумме; сегменты проверяются по сумме длин).

## [0.4.0] - 2026-12-10

### Добавлено

- Модуль split: позиции `abs:N` / `sni` / `host` / `sni±N` / `host±N`; режимы forward
  и disorder; нарезка больших payload на сегменты ≤ MTU; сборка замен через
  `pkt_build` с сохранением адресов, TTL, seq-пространства и флагов.
- Исполнение DROP+RAW: raw-эмиттер в демоне (IPv4/IPv6, SO_MARK), планы
  (`engine_plan`), шаги стратегий (`engine_steps`), транзакционный fallback при
  ошибке emission.
- Обработка ретрансмитов: TLP/fast-retransmit ядра после DROP пересобирается тем же
  split-планом, полный ClientHello на провод не попадает.
- nfqueue: `drop(id)` для удержанных пакетов, TRC-трейсы hold/accept/drop.
- netns-тест split с AF_PACKET-захватом: проверяет количество сегментов, отсутствие
  «целого» hello на проводе и целостность потока у сервера.

### Исправлено

- **Критический баг чексумм**: в IPv4 pseudo-header протокол суммировался как
  0x06<<8 вместо 0x0006 — все TCP/UDP-чексуммы, собранные нами, были неверны; ядро
  и тесты-эталоны содержали ту же ошибку, поэтому проблема не ловилась. Добавлена
  независимая проверка чексумм для emissions в юнит-тестах.
- Двойное освобождение удержанного id (accept после drop) при shutdown.
- `.clang-tidy`: комментарии вынесены из YAML-скаляра; шумная проверка optional
  отключена для CHECK-style тестов.

## [0.3.0] - 2026-12-10

### Добавлено

- Слой L7 (`src/l7/`): разбор TLS record/handshake, ClientHello с SNI и ECH,
  извлечение `Host` из HTTP/1.x; быстрая классификация payload.
- `l7_reasm`: bounded-реассемблинг TCP-потока по seq (перекрытия, ретрансмиты,
  gap-детект, лимит 16 КБ) — фундамент разбора ClientHello из нескольких сегментов
  и GSO-агрегатов.
- Engine: таблица потоков с LRU/TTL и лимитом записей; матчинг стратегий по L7,
  портам и host-паттернам (точное совпадение или поддомен).
- Pipeline решений: HOLD-очередь nfqueue, release по готовности ClientHello или
  таймауту 200 мс; gap/malformed/переполнение отпускают пакеты без мутаций.
- nfqueue: поддержка отложенных вердиктов (`hold`/`accept(id)`/`release_all`),
  лимит удерживаемых пакетов, счётчики held/dropped.
- Контракт конфига: аддитивное поле `hosts` у стратегий (валидация, text/JSON dump).
- Golden: TLS-кейс (`action: tls`) с проверкой SNI.
- Netns-тест: ClientHello, размазанный по 3 сегментам (MSS 400), склеивается,
  SNI извлекается, стратегия выбирается, сервер получает все байты.
- Юнит-тестов стало 95: чексуммы/пакеты/L7/reasm/flow/match/pipeline.

### Исправлено

- HOLD-таймаут 100 мс оказался на границе доставки сегментов; поднят до 200 мс,
  а тест переведён на честную сегментацию (MSS 400, отправка без пауз).
- Освобождение held-пакетов при shutdown/ошибках: release_all перед drain,
  чтобы ядро не дропало очередь при закрытии.

## [0.2.0] - 2026-12-10

### Добавлено

- Слой пакетов (`src/packets/`): IPv4 (опции, фрагментация), IPv6 (bounded-обход
  extension-заголовков, fragment header), TCP (data offset, опции MSS/TS/MD5, флаги),
  UDP; единый `PktView` с L3/L4/payload-смещениями; flow-ключи (v4/v6, reverse, hash, текст).
- `util/checksum`: Internet checksum, IPv4/IPv6 pseudo-header, TCP/UDP; полный пересчёт
  чексумм после мутаций и in-place сеттеры (`set_ttl`, `set_tcp_seq`).
- `pkt_build`: сборка IPv4/IPv6 + TCP/UDP «с нуля» с валидными чексуммами — фундамент
  DROP+RAW для фаз split/fake.
- Интеграция парсера в nfqueue callback: счётчики `parsed/malformed/truncated`,
  TRC-дамп первых пакетов (proto, payload_len, gso, csum_partial).
- Golden-тесты: воспроизводимые hex-фикстуры (`tools/mkfixtures.py`) + раннер;
  6 кейсов (v4/v6 TCP, UDP, payload, два malformed).
- Netns-проба GSO: подтверждено эмпирически, что ядро отдаёт агрегированные
  супер-пакеты (32–47 КБ) — архитектурное предположение о сегментации исправлено.
- Юнит-тестов стало 63 (+26): чексуммы против независимой реализации, разбор,
  сборка, rewrite, flow.

### Исправлено

- IPv4 `total_length` в сборщике не включал длину заголовка — парсер видел обрезанный пакет.
- Для non-first фрагментов `l4_offset` не сбрасывался, из-за чего `has_l4()` врал.
- Буфер чтения nfqueue (64 КБ) обрезал ~64-килобайтные GSO-агрегаты и ронял демон;
  теперь 256 КБ, усечённые агрегаты считаются отдельно и проходят без мутаций.
- Netlink-ошибка разбора больше не останавливает демон с первого раза (порог + WARN).

## [0.1.0] - 2026-12-10

### Добавлено

- Менеджер nftables на libnftables: одна транзакция (`destroy` + `add`), dry-run,
  читаемый error buffer, идемпотентная очистка stale-таблицы на старте.
- Генератор ruleset (чистая функция): egress-хук `postrouting priority 101` (после
  srcnat), ingress-хук `raw`, исключение по mark для своих пакетов, портовые правила
  из стратегий, ingress-наблюдения (RST/ICMP).
- NFQUEUE: две очереди на одном netlink-сокете, `COPY_PACKET`, `maxlen=8192`,
  `FAIL_OPEN`, увеличенный `SO_RCVBUF`, батч-приём, счётчики; pass-through ACCEPT.
- Raw-эмиттер: IPv4/IPv6 `IP_HDRINCL`, `SO_MARK`, `SO_BINDTODEVICE`, обработка
  `EMSGSIZE`.
- Демон: signalfd, poll-цикл, `sd_notify` (READY/WATCHDOG/STOPPING) без libsystemd,
  graceful shutdown (снять правила → дочитать очередь → закрыть), метрики по SIGUSR1,
  честный SIGHUP-ответ «reload в поздней фазе».
- Команды `doctor` (capabilities, netns, nftables, nfqueue, rmem, модуль; text/json)
  и `selftest` (config + dry-run ruleset, skip без CAP_NET_ADMIN).
- `run --dry-run` печатает разрешённый конфиг и итоговый nftables ruleset.
- Netns-тесты без root через user+net namespace: pass-through (обе очереди видят
  пакеты, таблица снимается) и crash-cleanup (kill -9 не blackhole'ит трафик,
  рестарт убирает stale-правила).
- systemd-пакетинг: `kestrel.service` с hardening, sysusers/tmpfiles, install/uninstall,
  `docs/systemd.md`.
- Проверки окружения в CI: unit + CLI + 2 netns-теста в Debug и ASan, clang-tidy без
  предупреждений.

### Исправлено

- `Nfq` больше не перемещается: callback привязывается к стабильному heap-адресу
  (иначе ядро писало в уже уничтоженный объект и счётчики оставались нулевыми).
- Netns-тесты ждут готовности демона по логу, а не по наличию таблицы: stale-таблица
  от прошлого запуска больше не вызывает гонку с SIGTERM.

## [0.0.1] - 2026-12-10

### Добавлено

- Скелет проекта: CMake 3.25+, пресеты `debug`/`release`/`asan`, жёсткие флаги
  компилятора (`-Werror`, без exceptions/RTTI).
- CLI-диспетчер с субкомандами `run`, `config`, `version`, `help` и стабильными
  exit codes.
- Контракт конфига `schema_version = 1`: модель, слои (defaults ← CLI), валидация
  с точными путями полей, канонический дамп и FNV-1a хеш конфига.
- Команды `config check|print|default|schema` (текст и JSON).
- Лог-подсистема: уровни ERR..TRC, подсистемы, стабильные event-id, форматы
  `pretty`/`plain`/`json`, bootstrap-логгер, stderr-sink с tty-детектом.
- Утилиты: `Result`/`Error`, big-endian helpers, строковые парсеры, RFC 3339
  таймстамп.
- 29 юнит-тестов и 17 интеграционных проверок CLI.
- Гейты: `tools/sizecheck.py` (≤1200 строк), `tools/layering.py` (правило слоёв),
  clang-format.
- Скрипты: `build`, `check`, `ci`, `fmt`, `run`, `hooks-install`.
- ADR-процесс (`docs/decisions/README.md`), `.editorconfig`.

### Известные ограничения

- `kestrel run` без `--dry-run` завершается с кодом 75: nfqueue-бэкенд появится
  на фазе 1.
- Файлы конфига (TOML) не поддерживаются до v1.1 — только CLI-флаги.
