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
- UDP-fake для голоса, детект STUN/RTP, QUIC можно не трогать;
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

## Установка и запуск

Есть два равнозначных способа. Первый — терминал, он самый стабильный и
подходит для скриптов. Второй — kestrel-menu, он понятнее для обычного
использования и делает те же действия.

### Способ 1: терминал

```bash
git clone <repo> kestrel
cd kestrel

cmake --preset release
cmake --build --preset release

# проверить выбранный профиль до запуска
./build/release/kestrel config check --config examples/proven/all-best.toml
./build/release/kestrel probe --config examples/proven/all-best.toml --host www.youtube.com

# установить бинарник, systemd-юнит и пользователя kestrel
sudo ./packaging/install.sh

# поставить профиль и включить автозапуск
# профиль all-best ссылается на ../lists и ../blobs, поэтому копируем их рядом
sudo install -Dm644 examples/proven/all-best.toml /etc/kestrel/kestrel.toml
sudo cp -r examples/lists /etc/lists
sudo cp -r examples/blobs /etc/blobs
sudo mkdir -p /etc/systemd/system/kestrel.service.d
sudo tee /etc/systemd/system/kestrel.service.d/config.conf >/dev/null <<'EOF'
[Service]
Environment=KESTREL_CONFIG=/etc/kestrel/kestrel.toml
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now kestrel

# проверить, что демон отвечает
kestrel status
journalctl -u kestrel -n 20 --no-pager
```

Если профиль ссылается на списки и блобы, их надо положить в доступное
демону место: systemd-юнит работает с `ProtectHome=yes`, поэтому пути в
`/home` недоступны. kestrel-menu делает это автоматически: копирует
списки и блобы в `/etc/kestrel/files` и переписывает конфиг.

Запуск без установки, в терминале:

```bash
sudo ./build/release/kestrel run --config examples/proven/all-best.toml --log-level=info
```

Остановка и удаление:

```bash
sudo systemctl disable --now kestrel
sudo ./packaging/uninstall.sh
```

### Способ 2: kestrel-menu

```bash
python3 tools/kestrel-menu.py
```

Меню само находит бинарник kestrel в PATH или в `build/release` и работает
как обычный пользователь: для действий нужен root, пароль вводится в
собственном окне меню, а не в системном sudo.

Что нажимать:

1. Статус: пункт Status. Если юнита нет, нажми `i` — меню установит
   пакет, поставит профиль по умолчанию и запустит демон.
2. Профиль: пункт Configs, выбери `all-best.toml` или другой, нажми
   Enter. Меню проверит конфиг, скопирует его со списками и блобами и
   перезапустит демон.
3. Проверка: пункт Diagnostics — журнал systemd с прокруткой (`j`/`k`,
   PgUp/PgDn, `g`/`G`, `R` для обновления).
4. Настройка вида: пункт Settings — цветовая схема (`←`/`→`) и режим
   графики. Настройки сохраняются между запусками.
5. About: случайный спрайт kestrel, `r` — другой, `v` — арт на весь экран.

Основные клавиши: `↑↓`/`j k` — движение, Enter — открыть или выполнить,
Esc — назад, `q` — выход. В Status действия: `s` start, `x` stop,
`r` restart, `e` enable, `d` disable, `i` install, `f` запуск в
foreground с выводом лога.

Меню не заменяет установку: оно делает те же шаги, что и команды из
первого способа, и полезно тем, что не надо помнить флаги.

## Стратегии: что и для чего работает

Все рецепты проверены на Интерсвязи. Подробные объяснения и как писать
свои — в [docs/configuration.md](docs/configuration.md).

| Что обходим | Стратегия | Профиль |
| --- | --- | --- |
| YouTube, TLS | `split(at=midsld) -> disorder(at=midsld)` | `youtube-best.toml` |
| SoundCloud, TLS | `ipfrag(abs:64)` | `soundcloud-best.toml` |
| Discord, TLS | `multisplit(at=midsld, repeats=3) -> disorder` | `discord-best.toml` |
| Discord, голос | `udp-fake(active_discord, repeats=6)` на 19294-19344, 50000-50100 | `discord-best.toml` |
| Discord, STUN | `udp-fake(stun2, repeats=6)` на UDP/443 | `discord-best.toml` |
| Всё сразу | все профили вместе | `examples/proven/all-best.toml` |

QUIC специально не блокируется: YouTube по нему работает, и лишний блок
только замедляет видео. Если провайдер отдельно режет QUIC, `quic-block`
добавляется осознанно.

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

## Безопасность и ограничения

- Fake не должен приниматься сервером: это главный инвариант, за ним
  следит fake_guard и счётчики в `kestrel status`.
- Демон не создаёт VPN, не расшифровывает трафик и не подменяет
  сертификаты.
- Работает только на локальной машине; роутером быть не умеет.
- Стратегии зависят от провайдера: проверенные на Интерсвязи рецепты не
  гарантированы в других сетях.
- Обход блокировок по IP, замедления CDN и TLS-hijack не лечится.
- Обновление и откат через kestrel-menu пока макеты; работает обычная
  установка через packaging/install.sh.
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
