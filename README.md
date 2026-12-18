# Kestrel

Демон обхода DPI для Linux. Перехватывает соединения через nftables и
NFQUEUE, пересобирает первые пакеты потока так, чтобы DPI не распознал
соединение, а сервер получил валидный TCP-поток без лишних байт.

Работает на уровне пакетов: split, disorder, multisplit, IP-фрагментация,
fake-пакеты с защитой и UDP-fake для голоса. Никаких VPN, прокси и
подмены сертификатов: трафик идёт напрямую, меняется только форма первых
пакетов.

<!-- TODO: здесь будет баннер/логотип и скриншоты kestrel-menu. -->

## Состояние

Проверено на живом провайдере Интерсвязь: YouTube, SoundCloud и Discord
(TLS, голос, STUN) работают с профилями из `examples/proven/`. На других
провайдерах DPI устроен иначе, поэтому эти же рецепты могут не сработать:
стратегии подбираются под конкретную сеть, а не «для всех сразу».

Что готово:

- nftables/NFQUEUE-перехват с fail-open и очисткой правил после краха;
- пересборка ClientHello из нескольких TCP-сегментов, HOLD/replay;
- DROP + RAW: оригинал дропается, вместо него уходят новые сегменты;
- split, order/disorder, multisplit, seqovl, IP-фрагментация;
- fake-пакеты, которые не должны приниматься сервером, с обязательным
  защитным слоем и детектором утечки;
- UDP-fake и udp-morph для голоса (в all-best — пул blob'ов + voice_guard), детект STUN/RTP, QUIC можно не трогать;
- конфиг TOML `schema_version = 2` с доменными и IP-списками;
- CLI, systemd-юнит, диагностика, локальная DPI-лаборатория и тесты;
- kestrel-menu: интерактивное меню для установки, запуска, конфигов,
  настроек и журнала.

Подробности по конфигу и стратегиям: [docs/configuration.md](docs/configuration.md).

## Требования

- Linux, проверено на Arch Linux.
- CMake 3.25+ и Ninja.
- GCC 14+ или Clang 19+ с поддержкой C++23.
- `libnftables`, `libnetfilter_queue`, `libmnl`.
  Arch: `sudo pacman -S nftables libnetfilter_queue libmnl`.
- `python3` для меню и служебных скриптов, `clang-format` для проверок.
- root для запуска демона (нужны CAP_NET_ADMIN и CAP_NET_RAW).

## Установка

Одна команда из GitHub: скачивает репозиторий, ставит зависимости, собирает
release, устанавливает бинарник, systemd-юнит и пользователя, кладёт конфиг
со списками и блобами в /etc/kestrel/files, ставит kestrel-menu, включает
демон и ждёт, пока он ответит.

```bash
curl -fsSL https://raw.githubusercontent.com/MrazOwner/kestrel/main/install.sh | sudo bash
```

Из клонированного репозитория то же самое:

```bash
git clone https://github.com/MrazOwner/kestrel
cd kestrel
sudo ./install.sh
```

Полезные варианты:

```bash
# другой профиль
sudo ./install.sh --config examples/proven/youtube-best.toml

# установка в /usr/local
sudo ./install.sh --prefix /usr/local

# без установки зависимостей через pacman
sudo ./install.sh --skip-deps

# посмотреть, что будет сделано, ничего не меняя
./install.sh --dry-run

# то же одной командой с параметрами
curl -fsSL https://raw.githubusercontent.com/MrazOwner/kestrel/main/install.sh \
  | sudo bash -s -- --config examples/proven/youtube-best.toml
```

После установки:

```bash
kestrel status
journalctl -u kestrel -f
kestrel-menu
```

Удаление:

```bash
sudo /usr/lib/kestrel/uninstall.sh
sudo rm -rf /etc/kestrel
```

### Запуск без установки

Для разработки или проверки профиля можно собрать release и запустить
демон прямо из репозитория:

```bash
cmake --preset release
cmake --build --preset release
./build/release/kestrel config check --config examples/proven/all-best.toml
sudo ./build/release/kestrel run --config examples/proven/all-best.toml
# при необходимости очистить conntrack при остановке:
sudo ./build/release/kestrel run --config examples/proven/all-best.toml --flush-conntrack --log-level=info
```

### kestrel-menu

Ставится вместе с проектом, запускается командой:

```bash
kestrel-menu
```

Он делает те же действия, что и терминал, но по пунктам меню: Status
(установка, запуск, рестарт), Configs (выбор и применение профиля),
Test (DNS/TCP/TLS-проверка доменов через выбранный профиль), Auto
(подбор стратегии для выбранной цели), Versions & rollback и Update
(установка и откат версий из GitHub-тегов), Diagnostics (журнал с
прокруткой), Settings (цветовая схема, графика). Пароль sudo спрашивается
в собственном окне меню.

Основные клавиши: `↑↓`/`j k` — движение, Enter — открыть или выполнить,
Esc — назад, `q` — выход. В Status: `s` start, `x` stop, `r` restart,
`e` enable, `d` disable, `i` install, `f` запуск в foreground. В Test:
Enter — выбранный домен, `a` — все, `e` — редактировать список,
`c` — выбрать профиль заново. В Auto: Enter — выбрать профиль/цель/запустить,
`p` — провайдер, Enter на результатах — применить кандидата, `r` — повторить,
`c` — сменить цель. В Versions & rollback: Enter — установить/откатить,
`r` — обновить список тегов. В Update: `c` — проверить GitHub, `u` — обновить.

## Стратегии: что и для чего работает

Все рецепты проверены на Интерсвязи. Подробные объяснения и как писать
свои — в [docs/configuration.md](docs/configuration.md).

| Что обходим | Стратегия | Профиль |
| --- | --- | --- |
| YouTube, TLS | `split(at=midsld) -> disorder(at=midsld)` | `youtube-best.toml` |
| SoundCloud, TLS | `ipfrag(abs:64)` | `soundcloud-best.toml` |
| Discord, TLS | `multisplit(at=midsld, repeats=3) -> disorder` | `discord-best.toml` |
| Discord, голос | `udp-morph(pool=voice_pool, mode=weighted, on_guard=rotate, first, pulse=10s, pulse_count=3, auto_ttl)` на 19294-19344, 50000-50100: пул `active_discord`/`stun2`, веса 5/3, диапазоны repeats/udplen/ttl [5,7], мутация байт; fake на первом пакете, быстрый voice_guard (800ms/2s/20), упреждающий pulse и auto_ttl по ICMP Time Exceeded; `discord-best.toml` остаётся статичным `udp-fake` | `all-best.toml` |
| Discord, STUN | `udp-fake(stun2, repeats=6)` на UDP/443 | `discord-best.toml` |
| Всё сразу | все профили вместе | `examples/proven/all-best.toml` |

QUIC специально не блокируется: YouTube по нему работает, и лишний блок
только замедляет видео. Если провайдер отдельно режет QUIC, есть два пути:
`quic-block` (увести клиент в TCP) или `quic-desync` с реалистичным fake
Initial. Второй вариант лежит отдельно в `examples/ab/quic-realistic.toml` и
не входит в `all-best.toml`: fake Initial крипто-валиден, DPI видит в нём
SNI, ALPN h3 и QUIC transport parameters, а сервер отбрасывает его из-за
битой UDP-чексуммы; настоящий Initial идёт фрагментами.

Что делать, если не работает у твоего провайдера:

1. `kestrel probe --config FILE --host HOST` — покажет, какая стратегия
   выбралась.
2. Запусти в foreground с `--log-level=debug` и посмотри, доходят ли
   сегменты.
3. Меняй по одному: позицию (`sni`, `midsld`, `endhost`), число
   сегментов, `disorder`, потом `ipfrag` или `fake`.
4. Проверяй на одном сайте, прежде чем включать всё.

## Конфигурация

Минимальный пример:

```toml
schema_version = 2
table = "kestrel"
fail_open = true
fake_ttl = 8

[lists]
youtube = ["youtube.com", "googlevideo.com", "ytimg.com"]

[strategy.youtube_tls]
lists = ["youtube"]
l7 = "tls"
dports = [443]
do = "split(at=midsld) -> disorder(at=midsld)"
```

Готовые конфиги: `examples/proven/` (проверенные), `examples/ab/` (наборы
для перебора), списки — `examples/lists/`, блобы fake — `examples/blobs/`.

Что есть в конфиге:

- `[lists]`: домены, CIDR и файлы со списками;
- `[strategy.*]`: `lists`, `hosts`, `l7`, `dports`, `dpi`, `do`;
- `do`: цепочка шагов `split`, `disorder`, `multisplit`, `ipfrag`,
  `fake`, `udp-fake`, `seqovl`, `ttl`, `dup`, `tamper`, `quic-block`,
  `quic-desync`, `wssize`, `mss`, `accept`, `drop`;
- позиции: `abs:N`, `sni`, `host`, `sni_mid`, `host_mid`, `sld`,
  `midsld`, `endhost` и смещения `±N`;
- Fooling-слои: `ttl`, `badsum`, `badseq`, `md5sig`, `ipid`, `hopbyhop`,
  `ts`, `datanoack`, `badack`.

Проверка конфига:

```bash
kestrel config check --config FILE
kestrel config print --config FILE
kestrel config schema --json
```

## CLI

Команды:

| Команда | Что делает |
| --- | --- |
| `kestrel run [--dry-run]` | запуск демона; dry-run печатает конфиг и nftables-правила |
| `kestrel config check [--config FILE]` | проверить конфиг |
| `kestrel config print [--json]` | канонический или JSON-вид конфига |
| `kestrel config default` | встроенный конфиг по умолчанию |
| `kestrel config schema [--json]` | описание схемы |
| `kestrel probe --host HOST [--port N] [--ip IP] [--json]` | офлайн: какая стратегия и план выбраны |
| `kestrel explain (--hex BYTES \| --packet FILE) [--json]` | разобрать один пакет и объяснить решение |
| `kestrel test --config FILE --host HOST \| --list FILE [--json]` | DNS/TCP/TLS-проверка через запущенный Kestrel с указанным профилем |
| `kestrel test --baseline --host HOST \| --list FILE [--json]` | та же проверка напрямую, без Kestrel (служба должна быть остановлена) |
| `kestrel auto --config FILE --target strategy.NAME [--db FILE]` | перебор кандидатов для одной стратегии по JSON-базе, с backup и откатом |
| `kestrel status [--json]` | состояние демона через control-сокет, без root |
| `kestrel dump [--last N] [--json]` | последние решения демона |
| `kestrel doctor [--json]` | проверка окружения: caps, nftables, nfqueue, буферы |
| `kestrel selftest` | проверить конфиг и ruleset без изменений в ядре |
| `kestrel version` | версия, git-хеш, тип сборки, schema_version |
| `kestrel help [command]` | помощь |

Глобальные флаги до команды: `-v`, `-vv`, `-q`, `--format=pretty|plain|json`,
`--log-level=err|warn|info|debug|trace`, `--no-color`.

Флаги `run`: `--dry-run`, `--config FILE`, `--table NAME`, `--queue-out N`,
`--queue-in N`, `--fake-ttl N`, `--fail-closed`, `--capture FILE`,
`--capture-ring N`, `--capture-only-decisions`, `--log-level`, `--log-format`.

Exit codes: `0` — успех, `1` — ошибка использования или конфига,
`2` — capabilities, `3` — nftables, `4` — nfqueue, `5` — selftest,
`75` — ошибка времени выполнения.

Примеры:

```bash
kestrel config check --config examples/proven/all-best.toml
kestrel probe --config examples/proven/all-best.toml --host www.youtube.com
kestrel explain --packet tests/golden/cases/ipv4_tcp_tls_clienthello.txt
sudo kestrel run --config examples/proven/youtube-best.toml --log-level=debug
kestrel status --json
kestrel dump --last 20
```

## Демон и systemd

- Юнит: `kestrel.service`, запускается от пользователя `kestrel` с
  capabilities CAP_NET_ADMIN и CAP_NET_RAW.
- Control-сокет: `/run/kestrel/kestrel.sock` (задаётся через
  `KESTREL_SOCKET` в юните), поэтому `kestrel status` и `kestrel dump`
  работают из-под обычного пользователя.
- Конфиг для системной службы: `/etc/kestrel/kestrel.toml`, путь задаётся
  через systemd drop-in с `Environment=KESTREL_CONFIG=...`.
- Логи: `journalctl -u kestrel -f`.
- Фоновый запуск: `sudo kestrel run --config FILE --log-level=info`.
- Запись трафика: `sudo kestrel run --config FILE --capture /tmp/kestrel.pcapng`.
- Перезагрузка конфига: SIGHUP перечитывает файл.

Диагностика:

```bash
kestrel doctor
kestrel selftest
kestrel status
journalctl -u kestrel -n 50 --no-pager
```

## Как это работает

1. nftables отправляет исходящие пакеты в NFQUEUE после srcnat, а входящие
   RST/ICMP — во вторую очередь.
2. Демон собирает ClientHello, даже если он размазан по нескольким TCP-
   сегментам.
3. Для подходящей стратегии оригинальные пакеты дропаются, вместо них
   отправляются новые сегменты с тем же потоком и seq.
4. Fake-пакеты уходят с защитным слоем, из-за которого сервер их
   отбрасывает; детектор ловит ACK, подтверждающий fake.
5. Всё, что не совпало со стратегиями, проходит без изменений; при сбое
   демона трафик не блокируется (fail-open).

## Windows

Есть минимальная Windows-версия: тот же движок и конфиги, вместо
nftables/NFQUEUE используется WinDivert, запуск в foreground от
администратора. Собирается отдельным бинарником на Windows, ОС выбирается
при сборке, не в рантайме. Подробности, сборка и ограничения:
[docs/windows.md](docs/windows.md), пошаговая сборка —
[BUILD-WINDOWS.txt](BUILD-WINDOWS.txt).

### Автоподбор стратегии

`kestrel auto` перебирает кандидатов из `examples/strategy/*.json` для одной
`strategy.*`, не меняя остальные стратегии. Нужен root. Если Kestrel уже
запущен, auto сам уходит в отдельную сеть и не трогает рабочий демон. По
умолчанию лучший кандидат записывается в конфиг с backup `.bak`, если он
лучше текущего; `--no-apply` только показывает таблицу, `--dry-run` проверяет
базы без запуска. В меню всё это доступно на экране Auto.

```
sudo kestrel auto --config examples/proven/all-best.toml \
  --target strategy.soundcloud_tls \
  --provider intersvyaz --no-apply
```

Если Kestrel уже запущен (служба или foreground), auto сам перезапускается в
отдельной сети и не трогает рабочий Kestrel:

```
sudo ./build/release/kestrel auto --config examples/proven/all-best.toml \
  --target strategy.soundcloud_tls \
  --provider intersvyaz \
  --attempts 5 --top 8 --no-apply
```

Auto создаёт временный network namespace с veth и NAT, помечает пересылаемые
пакеты fake-меткой Kestrel, чтобы хост-демон их не трогал, и запускает себя
внутри namespace. После выхода namespace, veth и правила nft удаляются;
`kestrel.service` на хосте продолжает работать. Нужны root, ip, nft и
включённый `ip_forward` (auto/скрипт включает и восстанавливает его сам).
Принудительно включить режим можно флагом `--isolated`, а старое поведение с
остановкой службы — `--stop-service`. Для ручного запуска остаётся
`scripts/auto-isolated.sh` (устанавливается в `/usr/lib/kestrel`).

Для Discord RTC auto работает через `udp_rtc`:

```
sudo ./build/release/kestrel auto --config examples/proven/all-best.toml \
  --target strategy.discord_voice --no-apply
```

Пока идёт звонок, auto находит активный голосовой endpoint из сокетов/conntrack
(или его можно передать через `--rtc-endpoint IP:PORT`) и шлёт 74-байтные
Discord IP Discovery запросы. Для `discord_stun` проверка идёт через STUN на
`stun.cloudflare.com:443`. Кандидаты для голоса теперь включают разные TTL,
repeats, STUN-подобный fake, ipfrag и режим `first` (fake только на первом
пакете UDP-потока). Если кандидат не быстрее текущего, но
нужен для долгой проверки (например, TTL 6 против всплесков раз в 5-10 минут),
его можно применить принудительно: `--apply-id dv-udp-fake6-ttl6`.

`--provider` подключает `examples/strategy/providers/<провайдер>/<target>.json`:
список отключённых кандидатов, приоритеты и новые варианты для конкретного
провайдера. Результаты пишутся в `<base>.results.json` рядом с overlay. Кандидаты
проверяются ступенчато: быстрая первая попытка, остальные — только если она
прошла. `--top N` ограничивает число кандидатов, `--results FILE` задаёт путь
для результатов. Неразрешающиеся TLS test_hosts auto пропускает с
предупреждением, чтобы устаревший хост не валил все кандидаты.

### Обновление и откат

В меню:

- Update → c проверяет GitHub-теги и показывает changelog новейшей версии;
- Update → u скачивает исходники тега, собирает release, сохраняет
  прошлую версию как rollback-снимок, ставит новый бинарник и меню,
  перезапускает службу и проверяет `kestrel status`; при сбое возвращает
  предыдущую версию;
- Versions & rollback → Enter переключает на выбранный тег: если версия
  уже собрана локально — мгновенно, иначе собирает её из GitHub;
- снимки версий лежат в `/usr/lib/kestrel/versions/`, поэтому откат на
  предыдущую версию не требует сети и сборки.

## Безопасность и ограничения

- Fake не должен приниматься сервером: это главный инвариант, за ним
  следит fake_guard и счётчики в `kestrel status`.
- Демон не создаёт VPN, не расшифровывает трафик и не подменяет
  сертификаты.
- Работает только на локальной машине; роутером быть не умеет.
- Стратегии зависят от провайдера: проверенные на Интерсвязи рецепты не
  гарантированы в других сетях.
- Обход блокировок по IP, замедления CDN и TLS-hijack не лечится.
- Обновление и откат в kestrel-menu собирают выбранный тег из исходников
  GitHub локально. Нужны build-зависимости и сеть; бинарники версий
  хранятся в /usr/lib/kestrel/versions. После обновления меню нужно
  перезапустить, чтобы подхватился новый код меню.
- Windows-версия не умеет auto/test/status/dump и обновление через меню.
- tlsrec не применяется на пути: добавление TLS-записи ломает TCP seq.
- Тесты и локальная DPI-лаборатория описаны в [docs/testing.md](docs/testing.md).

## Разработка

```bash
./scripts/build.sh     # debug-сборка
./scripts/check.sh     # сборка, гейты, тесты, формат
./scripts/ci.sh        # check + ASan/UBSan
./scripts/fmt.sh       # clang-format
```

Архитектура: [docs/architecture.md](docs/architecture.md).
Решения: [docs/decisions/README.md](docs/decisions/README.md).
История версий: [CHANGELOG.md](CHANGELOG.md).
Лаборатория: [docs/testing.md](docs/testing.md).
Systemd: [docs/systemd.md](docs/systemd.md).

Структура: `src/app` — жизненный цикл и CLI, `src/configs` — конфиг,
`src/packets` — пакеты, `src/l7` — TLS/HTTP, `src/engine` — решения,
`src/nfqueue` — перехват и raw, `src/split` и `src/desync` — техники,
`tools/kestrel-menu.py` — интерактивное меню, `examples/` — конфиги.
