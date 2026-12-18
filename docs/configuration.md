# Конфигурация Kestrel

Практический справочник: как читается конфиг, что означают секции и ключи,
как записывается стратегия и какие рецепты реально проверены на живом
провайдере. Внутреннее устройство движка описано в
[docs/architecture.md](architecture.md).

Конфиг — TOML, `schema_version = 2`. Проверить файл без запуска демона:

```bash
kestrel config check --config examples/proven/all-best.toml
kestrel config print --config examples/proven/all-best.toml
kestrel config schema --json
```

## 1. Верхний уровень

```toml
schema_version = 2
table = "kestrel"
queue_out = 0
queue_in = 1
fail_open = true
fake_ttl = 8
voice_guard = true
voice_guard_silence_ms = 1200
voice_guard_min_packets = 8
voice_guard_cooldown_ms = 5000
voice_guard_max_rearms = 3
log_level = "info"
log_format = "pretty"
```

| Ключ | По умолчанию | Смысл |
| --- | --- | --- |
| `schema_version` | обязательно `2` | версия контракта конфига |
| `table` | `kestrel` | имя таблицы nftables |
| `queue_out` | `0` | номер NFQUEUE для исходящих |
| `queue_in` | `1` | номер NFQUEUE для входящих (RST/ICMP-фильтр) |
| `fail_open` | `true` | при сбое демона трафик не блокируется |
| `fake_ttl` | `8` | TTL fake-пакетов по умолчанию (1..32) |
| `voice_guard` | `false` | voice/rtc watchdog: перевзводить `udp-fake(first)`, если исходящий UDP-поток идёт, а входящий затих |
| `voice_guard_silence_ms` | `1200` | сколько ждать входящий UDP, прежде чем считать поток затихшим (100..60000) |
| `voice_guard_min_packets` | `8` | минимум исходящих UDP-пакетов потока для срабатывания (1..1000) |
| `voice_guard_cooldown_ms` | `5000` | пауза между перевзводами (0..60000) |
| `voice_guard_max_rearms` | `3` | максимум перевзводов на один поток (0..20) |
| `log_level` | `info` | `err`, `warn`, `info`, `debug`, `trace` |
| `log_format` | `pretty` | `pretty`, `plain`, `json` |

Пути в конфиге (`file = "..."`, `blob=...`) разрешаются от каталога самого
конфига. Демон, запущенный systemd, работает с `ProtectHome=yes`: если
устанавливаете конфиг вручную, не оставляйте в нём ссылки на `/home`.

## 2. Списки

```toml
[lists]
youtube = ["youtube.com", "googlevideo.com", "ytimg.com", "*.youtube.com"]
nets    = ["203.0.113.0/24", "2001:db8::/32"]
big     = { file = "../lists/youtube.txt" }
```

- Список — массив доменов или CIDR, либо `{ file = "путь" }`.
- В файле одна строка на запись: домен или CIDR; пустые строки и `#`
  игнорируются.
- Домены матчатся как точное имя или родительский домен: `youtube.com`
  ловит `www.youtube.com`. Поддерживаются glob-шаблоны `*` и `?`.
- Сети (CIDR) используются только когда SNI неизвестен (ECH, битый hello,
  UDP): при известном хосте решают доменные списки.
- `hosts = [...]` у стратегии — то же самое, но прямо в стратегии, без
  отдельного `[lists]`.

## 3. Стратегии

```toml
[strategy.youtube_tls]
lists = ["youtube"]        # имена из [lists]
hosts = ["example.com"]    # или прямые шаблоны
l7 = "tls"                 # any, tls, http, quic, udp, stun, rtp
dports = [443, "50000-50100"]
dpi = ""                   # checksum-aware, reassembling, stateless, ech
do = "split(at=midsld) -> disorder(at=midsld)"
```

| Ключ | Смысл |
| --- | --- |
| `lists` | списки доменов/CIDR, которые матчатся |
| `hosts` | прямые домены или glob-шаблоны |
| `l7` | протокольный класс: `any`, `tls`, `http`, `quic`, `udp`, `stun`, `rtp` |
| `dports` | порты назначения: числа или строки-диапазоны |
| `dpi` | класс DPI, меняет только fooling (см. ниже) |
| `do` | стратегия: цепочка шагов через `->` |

Выбор стратегии:

1. Проверяются стратегии в порядке файла, берётся первая подходящая по
   порту, `l7` и хосту.
2. Если SNI известен, IP/CIDR-списки не решают; если SNI нет — наоборот,
   подходят только стратегии с сетями.
3. Стратегия без `lists`, `hosts` и сетей считается fallback: она
   подходит ко всему. Ставьте её последней.
4. `dpi = "ech"` ограничивает стратегию ECH-потоками.

## 4. Позиции разрезов

| Позиция | Где режет |
| --- | --- |
| `abs:N` | N-й байт payload (0 = начало) |
| `sni` / `sni+N` / `sni-N` | начало SNI в ClientHello |
| `host` / `host+N` / `host-N` | начало Host в HTTP |
| `sni_mid`, `host_mid` | середина SNI/Host |
| `sld`, `sld+N`, `sld-N` | начало SLD (`youtube` в `www.youtube.com`), с учётом `co.uk` |
| `midsld`, `midsld+N`, `midsld-N` | середина SLD |
| `endhost`, `endhost+N`, `endhost-N` | конец хоста |

Для IP-фрагментации позиция кратна 8 байт: `ipfrag(abs:64)`.

## 5. Шаги стратегии

```
split(at=midsld) -> disorder(at=midsld)
multisplit(at=midsld, repeats=3) -> disorder
fake(ttl=8, fool=badsum+badseq) -> split(at=sni)
ipfrag(abs:64)
udp-fake(blob=../blobs/stun2.bin, repeats=6)
udp-fake(blob=../blobs/active_discord.bin, repeats=4, first)
```

| Шаг | Аргументы | Что делает |
| --- | --- | --- |
| `split` | `at=POSITION` | режет ClientHello на два TCP-сегмента |
| `disorder` | `at=POSITION` | отправляет хвост раньше головы |
| `multisplit` | `at=POSITION`, `repeats=N` | первый разрез по позиции, остаток на N частей (2..8) |
| `fake` | `ttl`, `fool`, `source`, `sni`, `dupsid`, `repeats`, `delay`, `padencap`, `set`, `unset`, `pattern=HEX` | decoy-пакет перед реальными сегментами; несколько `fake` в цепочке отправляются подряд, `pattern` задаёт произвольный TLS-подобный payload |
| `udp-fake` | `blob=FILE`, `repeats=N`, `pattern=HEX`, `udplen=N`, `first` | UDP: N fake-датаграмм с низким TTL, затем настоящая; `udplen` выравнивает длину fake-датаграммы; `first` включает fake только на первом пакете UDP-потока, остальные пакеты идут без изменений |
| `udp-morph` | `pool=NAME`, `mode=random\|sequence\|weighted`, `on_guard=rotate`, `repeats=lo..hi`, `udplen=lo..hi`, `ttl=lo..hi`, `mutate=off:len,...`, `pulse=10s`, `pulse_count=N`, `auto_ttl`, `auto_ttl_max=N`, `first` | пул blob'ов из `[blob_pool.NAME]`; выбор варианта на burst, диапазоны длины/TTL/repeats, мутация случайных байт в каждой копии, периодический pulse; `on_guard` меняет вариант при перевзводе voice_guard |
| `ipfrag` | `abs:N` | IP-фрагментация пакета (TCP и UDP) |
| `seqovl` | `overlap=N`, `pattern=HEX` | decoy-сегмент с seq ниже реального |
| `ttl` | `N` или без аргумента | переписать hop limit реального пакета |
| `dup` | `repeats=N` | N копий, все кроме последней с TTL 1 |
| `tamper` | `at=POSITION` | испортить один байт payload |
| `quic-block` | — | дропать QUIC, клиент уйдёт в TCP |
| `quic-desync` | `ttl`, `repeats`, `at=abs:N`, `pattern` | fake QUIC Initial + IP-фрагментация |
| `wssize` | `window=N` | переписать TCP window |
| `mss` | `mss=N` | переписать/вставить MSS в SYN |
| `tlsrec` | `at=POSITION` | разбить hello на две TLS-записи; экспериментально, с трансляцией TCP seq/ack |
| `oob` | `at=POSITION` | URG-байт вне окна (экспериментально) |
| `accept` / `drop` | — | терминальное решение |

Семантика fake и защита: fake никогда не должен приниматься сервером,
поэтому guard сам добавляет обязательный слой, если в `fool` нет сильного
(например, только TTL превращается в TTL + badsum). Фейк уходит с тем же
5-tuple, но с notrack-пометкой, чтобы conntrack не загрязнялся.

## Voice guard (rtc_watchdog)

Включается ключом `voice_guard = true` и работает вместе с `udp-fake(..., first)`
или `udp-morph(..., first)`. В `all-best` включён `voice_guard` с `udp-morph`:
пул `voice_pool`, `first`, `on_guard=rotate`; пороги `silence=800ms`,
`min_packets=6`, `cooldown=2s`, `max_rearms=20`. `pulse`, `mutate` и `auto_ttl`
остаются экспериментальными и в `all-best` сейчас выключены: после регрессии
сначала проверяем проверенную базу, затем включаем их по одному. Статичный
`udp-fake` остаётся в `discord-best.toml` как запасной профиль.
Для каждого UDP-потока, где сработала стратегия с `first`, движок хранит
время последнего исходящего и входящего пакета. Если исходящие пакеты
продолжают идти, а входящих нет дольше `voice_guard_silence_ms` (и уже
отправлено не меньше `voice_guard_min_packets` пакетов), на следующем
исходящем пакете серия `udp-fake` отправляется повторно, как на первом.
Срабатывания ограничены `voice_guard_cooldown_ms` и
`voice_guard_max_rearms` на поток; входящий пакет сбрасывает признак
затишья. Счётчики: `voice_stalls` и `voice_rearms` в `kestrel status`.

Чтобы guard видел ответы, при `voice_guard = true` nftables дополнительно
отправляет входящие UDP с source-портов стратегий с `udp-fake(first)` в
очередь `queue_in`. Порты берутся из `dports`/`dport_ranges` таких стратегий;
если у стратегии не заданы порты, входящий поток не наблюдается. Без
`voice_guard` входящий UDP в очередь не попадает.

## udp-morph: пул blob'ов

`udp-morph` — экспериментальная замена `udp-fake` с пулом blob'ов и
рандомизацией параметров. Пул описывается отдельной таблицей, файлы
загружаются при разборе конфига:

```toml
[blob_pool.voice_pool]
blobs = ["../blobs/active_discord.bin", "../blobs/stun2.bin"]
weights = [5, 3]          # нужно для mode=weighted
repeats = [4, 8]          # на один burst
udplen = [1180, 1320]     # цель; blob короче добивается, длиннее не режется
ttl = [4, 6]
mutate = "8:12, 20:8"

[strategy.discord_voice]
lists = ["discord_nets"]
l7 = "udp"
dports = ["19294-19344", "50000-50100"]
do = "udp-morph(pool=voice_pool, mode=weighted, on_guard=rotate, first, pulse=10s, pulse_count=3, auto_ttl)"
```

- `mode=random` — равномерный выбор blob на burst;
- `mode=sequence` — круговая последовательность на flow;
- `mode=weighted` — веса из пула;
- `on_guard=rotate` — при срабатывании voice_guard (перевзвод `first`-fake)
  выбрать следующий элемент пула;
- диапазоны `repeats`, `udplen`, `ttl` — в шаге или в пуле; шаг переопределяет пул;
- `first` работает как у `udp-fake`; voice_guard понимает `udp-morph` так же;
- `mutate = "8:12, 20:8"` — в каждой fake-копии случайно перезаписываются
  байты `[8, 8+12)` и `[20, 20+8)`; для `stun2` это Transaction ID, поэтому
  копии перестают быть одинаковыми; диапазоны можно задать в пуле или в шаге;
- `pulse=10s` (требует `first`) — раз в интервал, пока идёт исходящий UDP,
  принудительно отправляется один burst fake-копий, не дожидаясь `voice_guard`;
  `pulse_count=3` — сколько fake-копий в этом импульсе (1..16, по умолчанию 1);
  при `on_guard=rotate` каждый pulse тоже берёт следующий blob;
- `ttl` в all-best ограничен `[5, 6]` как fallback; при `auto_ttl` он заменяется
  на выученный TTL (см. ниже); на пути к Discord голосовому серверу в ЭК
  провайдера серый хоп виден на 3-м хопе, Cloudflare — на 7-м, поэтому
  fallback поднят с 4 до 5 (и ограничен 6), чтобы не умирать раньше ТСПУ и не долетать до Cloudflare на 7-м хопе;
- `auto_ttl` — best-effort: при первом плане (и повторно, если ответов нет)
  отправляются короткие STUN-подобные UDP-зонды с TTL `2..auto_ttl_max`
  (по умолчанию `7`) на тот же 5-tuple, что и голосовой flow. Входящие
  ICMP Time Exceeded (v4 type 11, v6 type 3) разбираются в
  `engine_auto_ttl`: зонд опознаётся по уникальной длине UDP в цитате
  (payload ICMP не цитирует, IP ID может переписать NAT, а уникальный
  source port сломал бы NAT-mapping). Маршрутизатор с приватным/CGNAT
  адресом на хопе `>= 3` считается частью сети провайдера; итоговый
  `auto_ttl = максимальный такой хоп + 1`. Кеш — на `/24` (v6 `/64`),
  5 минут; при отсутствии приватных ответов остаётся `ttl` из пула.
  Счётчики: `auto_ttl_probes`, `auto_ttl_replies`, `auto_ttl_learned`,
  `auto_ttl_fallbacks`. Автоматика не сработает через прозрачный ТСПУ без
  ICMP или провайдера с публичными адресами — тогда работает fallback;
- вместо `blobs = [пути]` можно задать `blobs_hex = ["hex", ...]` — тогда
  пул полностью встроен в конфиг (так устроен `all-best-inline.toml`).

Выбор blob'а и параметров пишется в `plan.reason`/`kestrel dump`
(`udp-morph pool=... blob=... repeats=... len=... ttl=...`). В `all-best`
пока не включено; экспериментальный профиль — `examples/ab/udp-morph-voice.toml`.

## 6. Fooling-слои

| Слой | Смысл |
| --- | --- |
| `ttl` | низкий hop limit, fake умирает по пути |
| `badsum` | битая L4-чексумма |
| `badseq` | seq вне окна |
| `md5sig` | опция TCP MD5 |
| `ipid` | IP ID повторяет seq клиента |
| `hopbyhop`, `hopbyhop2` | IPv6 extension-заголовки |
| `ts` | TCP timestamp назад |
| `datanoack` | снять ACK |
| `badack` | сдвинуть ack_seq |

Классы `dpi`:

- `stateless` — fake не отправляется, остаётся только структурный десинк.
- `checksum-aware` — вместо badsum используется md5sig.
- `reassembling` — принимается как подсказка, но стратегия не переписывается.
- `ech` — стратегия только для ECH-потоков.

## 7. QUIC

QUIC-стратегии работают по `l7 = "quic"` и порту 443/UDP. Два основных
сценария:

- `quic-block` - дропать QUIC, чтобы клиент ушёл в TCP, где работают
  TLS-профили;
- `quic-desync` - отправить реалистичный fake Initial с SNI, который DPI
  блокирует, а настоящий Initial отправить фрагментами, чтобы stateless DPI
  не смог его прочитать.

Аргументы `quic-desync`:

| Аргумент | Смысл |
| --- | --- |
| `sni=HOST` | SNI в fake Initial; по умолчанию берётся из настоящего |
| `alpn=h3` | ALPN в реалистичном ClientHello (по умолчанию `h3`) |
| `fake_ttl=N` | TTL fake-датаграмм |
| `repeats=N` | сколько fake-копий отправить |
| `at=abs:N` | позиция IP-фрагментации настоящего Initial |
| `udplen=N` | длина fake Initial, 1200..1400 (по умолчанию 1200) |
| `pattern=HEX` | payload для простого fake, если реалистичный не собрался |

Fake Initial - настоящий QUIC v1 Initial: рандомные DCID/SCID, ключи из
DCID, TLS 1.3 ClientHello с SNI, ALPN h3, supported_groups, X25519
key_share, QUIC transport parameters и GREASE. DPI может его расшифровать
и увидеть правдоподобный ClientHello; сервер отбрасывает fake из-за битой
UDP-чексуммы, а настоящий Initial доставляется только после сборки
IP-фрагментов.

Пример: `examples/ab/quic-realistic.toml`. Это отдельный профиль, а не
часть `all-best.toml`: на проверенном провайдере YouTube работает через
QUIC без вмешательства.

## 8. Проверенные рецепты

Все рецепты ниже подтверждены на провайдере Интерсвязь. На других
провайдерах они могут не работать: DPI ведёт себя по-разному, подбирайте
свой вариант через `kestrel probe` и логи.

YouTube, TLS:

```toml
[strategy.youtube_tls]
lists = ["youtube", "googlevideo"]
l7 = "tls"
dports = [443]
do = "split(at=midsld) -> disorder(at=midsld)"
```

SoundCloud, TLS:

```toml
[strategy.soundcloud_tls]
lists = ["soundcloud"]
l7 = "tls"
dports = [443]
do = "ipfrag(abs:64)"
```

Discord, TLS и голос:

```toml
[strategy.discord_tls]
lists = ["discord"]
l7 = "tls"
dports = [443, 2053, 2083, 2087, 2096, 8443]
do = "multisplit(at=midsld, repeats=3) -> disorder"

[strategy.discord_voice]
lists = ["discord_nets"]
l7 = "udp"
dports = ["19294-19344", "50000-50100"]
do = "udp-fake(blob=../blobs/active_discord.bin, repeats=6)"

[strategy.discord_stun]
lists = ["discord_nets"]
l7 = "stun"
dports = [443]
do = "udp-fake(blob=../blobs/stun2.bin, repeats=6)"
```

QUIC не трогаем: YouTube работает по QUIC, и блокировка QUIC только
замедляет видео. Если провайдер блокирует QUIC отдельно, добавляйте
`quic-block` осознанно.

Готовые файлы лежат в `examples/proven/`: `youtube-best.toml`,
`soundcloud-best.toml`, `discord-best.toml`, `all-best.toml` (всё вместе).

## 9. Порядок работы

1. Напишите конфиг, проверьте его: `kestrel config check --config FILE`.
2. Посмотрите, какая стратегия выберется для хоста:
   `kestrel probe --config FILE --host www.youtube.com`.
3. Запустите в foreground с логами: `sudo kestrel run --config FILE --log-level=debug`.
4. Убедитесь, что сайт открывается, а в логах нет утечек fake.
5. Установите конфиг как системный: `sudo ./packaging/install.sh` или через
   kestrel-menu (Configs → выбрать профиль → Enter).
6. Если провайдер ведёт себя иначе, меняйте одну вещь за раз: сначала
   `split`/`multisplit`, потом `disorder`, потом `ipfrag`/`fake`.

## 10. Частые ошибки

- `config check` не проходит: точное поле и позиция указаны в ошибке.
- Стратегия не матчится: проверьте `l7`, `dports` и написание домена;
  `probe` покажет причину.
- Сайт открывается, но видео тормозит: вероятно, провайдер режет CDN по IP;
  split/fake это не лечат.
- Fake долетает до сервера: это ошибка конфигурации или сети, смотрите
  `kestrel dump` и счётчик `fake_leaks` в `kestrel status`.
- `tlsrec` экспериментален: он требует трансляции TCP seq/ack и NFQUEUE-замены
  пакетов; работает только в начальном user namespace (не в rootless
  контейнере). Входящий TCP в очередь попадает только для flow, реально
  начавших tlsrec (динамические nft-сеты `tlsrec_flows4/6`, timeout 1h).
  SACK-блоки server→client транслируются вместе с ACK. В `all-best` его нет;
  для продакшена используйте `multisplit`/`ipfrag`.
