# Kestrel

Демон обхода DPI для Linux на уровне пакетов: перехватывает соединения через
nftables/NFQUEUE, пересобирает первые пакеты потока (split, disorder, fake, …) так,
чтобы DPI не распознал соединение, а сервер получил валидный TCP-поток.

Архитектура и принятые решения — в [docs/architecture.md](docs/architecture.md),
процесс изменения контрактов — в [docs/decisions/README.md](docs/decisions/README.md).
История версий и правила версионирования — в [CHANGELOG.md](CHANGELOG.md):
MINOR — заметное обновление, PATCH — только исправления (один мелкий фикс версию
не поднимает; такие правки копятся в `[Unreleased]`).

**Статус:** фазы 0–4 завершены, дерево приведено к плану; фаза 5a — движок решений
(профиль, fallback по host, reason codes, `kestrel explain`); фаза 5b — диагностика
(ctl-сокет `status`/`dump`, аннотированный pcapng, blackbox); фаза 6a — IPv6-фрагментация,
слои `ipid`/`hopbyhop` и фильтр инжектированных RST/ICMP redirect; фаза 6b — техники
`ttl`, `dup`, `seqovl` и `fakeopt:repeats`; фаза 6d — fake из реального ClientHello
(`source=real-ch`, `sni`, `dupsid`); фаза 6e — `tlsrec`, `oob`, `ts`/`datanoack`/`badack`,
`fakedsplit-pattern`. Работают: перехват, слой пакетов, L7 (ClientHello/HTTP,
реассемблинг, HOLD/replay), **split через DROP + RAW** и **fake с guard'ом**:
фейк уходит в провод с обязательным слоем, который сервер обязан отбросить
(TTL + битая сумма / badseq / TCP MD5), shield дропает ответные RST/ICMP,
детектор утечки ловит ACK, подтверждающий фейк.

## Что уже работает

- Сборка CMake + Ninja с `-Wall -Wextra -Wpedantic -Werror -fno-exceptions -fno-rtti`.
- Менеджер nftables: одна транзакция (`destroy` + `add`), `--dry-run`, идемпотентная
  очистка после краха, qnum/table из конфига.
- NFQUEUE pass-through: две очереди (egress после srcnat, ingress на raw), `FAIL_OPEN`,
  maxlen, батч-приём, счётчики; корректный shutdown (снять правила → дочитать → закрыть).
- Демон в foreground: signalfd (TERM/INT/HUP/USR1/USR2), `sd_notify` без libsystemd,
  watchdog-heartbeat, метрики по SIGUSR1.
- Команды `doctor` (диагностика окружения) и `selftest` (dry-run правил без root).
- Слой пакетов: IPv4/IPv6 (с цепочкой extension-заголовков), TCP (опции MSS/TS/MD5),
  UDP, L4-смещения и payload; сборка пакетов «с нуля» для будущих raw-инъекций;
  полный пересчёт IPv4/L4-чексумм после мутаций; flow-ключи и печать для логов.
- Golden-тесты на воспроизводимых hex-фикстурах (`tools/mkfixtures.py`) и netns-проба
  GSO: подтверждено, что ядро отдаёт агрегированные супер-пакеты, парсер их держит.
- L7: TLS record/handshake разбор, SNI и ECH, HTTP Host; bounded-реассемблинг
  ClientHello с учётом GSO-агрегатов и ретрансмитов.
- Engine: таблица потоков (LRU/TTL), матчинг стратегий по L7/порту/host-паттернам,
  HOLD-очередь nfqueue с release по готовности ClientHello или таймауту 200 мс.
- Netns-тест: ClientHello, размазанный по нескольким сегментам (MSS 400), склеивается,
  SNI извлекается, стратегия выбирается, сервер получает все байты.
- Split: позиции `abs:N`/`sni`/`host`/`sni+N`/`sni-N`, порядок forward/disorder,
  разбиение больших payload на сегменты ≤ MTU, исполнение DROP + RAW через raw-сокеты,
  транзакционный fallback (если emission не удался — оригинал пропускается).
- Ретрансмиты: ядро после DROP делает TLP/fast-retransmit исходного сегмента — такие
  пакеты в пределах десинкаемого диапазона разбиваются заново, полный ClientHello на
  провод не уходит.
- Netns-тест split: AF_PACKET-захват подтверждает, что на проводе 2+ сегмента,
  ни один не несёт весь hello, сервер получает поток целиком.
- **Fake + fake_guard**: TLS-блоб генерируется шаблоном; guard применяет слои
  (hop-limit, битая L4-сумма, out-of-window seq, TCP MD5 option) и никогда не
  выпускает фейк без сильного слоя — TTL-only автоматически получает badsum.
- **Shield**: входящие RST и ICMP (включая ICMP с цитатой нашего фейка) дропаются
  на время ожидания; **детектор утечки** по ACK, покрывающему fake-seq.
- nftables: raw-output цепочка с `notrack` для своих пакетов — коннетрак не
  загрязняется фейками с тем же 5-tuple.
- `split_ip`: IPv4 **и IPv6** фрагментация (`ipfrag`) как шаг стратегии
  (`StepKind::ipfrag`, IPv6 — Fragment header, 8-байтовая граница).
- **Главный netns-стенд `fake-not-delivered`**: три namespace (client — router — server),
  захват на обеих сторонах. Фейк с TTL=1 виден до роутера и не виден серверу;
  split-сегменты доходят, сервер получает ClientHello целиком.
- Диагностика: `run --capture FILE` пишет аннотированный pcapng (комментарий на
  каждый пакет: решение/хост/стратегия/emissions) и держит blackbox-кольцо;
  SIGUSR2 выгружает `<FILE>.blackbox.jsonl`. `kestrel status`/`dump` — через
  unix-сокет, без root.
- Движок решений: компилируемый профиль стратегий (`engine_strategy`), per-host
  fallback с backoff после видимого провала (RST/ICMP/утечка фейка), reason codes
  (`reason.h`) и `kestrel explain` для одного пакета без root.
- Netns-тесты без root: pass-through, GSO-проба, crash-cleanup (kill -9 не blackhole'ит трафик).
- systemd-пакетинг: unit с hardening, sysusers/tmpfiles, install/uninstall.
- CLI с субкомандами и стабильными exit codes (см. ниже).
- Контракт конфига `schema_version = 2`: `[lists]`, `[strategy.<name>]`, pipeline-DSL `do`, ADR-7
  с точными путями полей, канонический дамп и стабильный хеш.
- Логи: уровни, подсистемы, стабильные event-id, форматы `pretty`/`plain`/`json`.
- Юнит-тесты (29) и интеграционные тесты CLI, `.sh`-гейты CI.
- Гейты: размер файла (≤1200 строк), правило слоёв по `#include`, clang-format.

## Требования

- Linux (Arch проверен), CMake ≥ 3.25, Ninja.
- Компилятор с C++23: GCC ≥ 14 (проверено на 16.2), Clang ≥ 19.
- `python3` для гейтов, `clang-format` для проверки формата, `git` для версии в `--version`.
- `libnftables`, `libnetfilter_queue`, `libmnl` (Arch: `nftables libnetfilter_queue libmnl`).

## Конфиг (v2)

```toml
schema_version = 2
fake_ttl = 4

[lists]
youtube = ["youtube.com", "googlevideo.com", "ytimg.com"]
blocked_nets = ["203.0.113.0/24"]

[strategy.youtube]
lists = ["youtube"]
l7 = "tls"
dports = [443]
do = "split(at=sni) -> fake(ttl=4, fool=ttl+badsum+badseq)"

[strategy.default]
do = "split(at=sni+0) -> fake(fool=ttl+badsum)"
```

`[lists]` умеет `general = { file = "/path/list.txt" }` (читается при загрузке,
относительно файла конфига). Полный контракт — [docs/architecture.md](docs/architecture.md) §9,
ADR — [docs/decisions/README.md](docs/decisions/README.md) (ADR-7).

## Быстрый старт

```bash
./scripts/build.sh                    # configure + build (build/debug/kestrel)
./build/debug/kestrel --version
./build/debug/kestrel config check --config ./kestrel.toml   # валидация файла: "ok"
./build/debug/kestrel config print --config ./kestrel.toml   # канонический v2 TOML
./build/debug/kestrel run --config ./kestrel.toml            # запуск с файлом
./build/debug/kestrel run --do "split(sni) -> fake(fool=ttl+badsum)"  # без файла
./build/debug/kestrel config print    # канонический вид конфига
./build/debug/kestrel run --dry-run   # собрать конфиг и выйти
```

## Тестовая DPI-лаборатория

`sudo ./tests/lab/lab.sh all` поднимает локальную сеть в netns (клиент + сервер +
симулятор DPI), гоняет матрицу TLS/QUIC/сетевых сценариев и печатает PASS/FAIL.
Хост-сеть не изменяется; всё удаляется на выходе. Подробности: `docs/testing.md`.

## Разработка

```bash
./scripts/check.sh          # после каждого изменения: сборка, гейты, тесты (вкл. netns), формат
./scripts/hooks-install.sh  # один раз: pre-commit с check.sh
./scripts/fmt.sh            # отформатировать код
./scripts/ci.sh             # полный прогон: check + ASan/UBSan сборка и тесты
./scripts/run.sh            # собрать и запустить kestrel с аргументами
```

## CLI (фаза 0)

| Команда | Что делает |
|---|---|
| `kestrel run [--dry-run] [--config FILE] [--do DSL]` | запуск демона; `--dry-run` печатает конфиг и ruleset |
| `kestrel config check [--config FILE] [--do DSL]` | провалидировать конфиг, вывести `ok` |
| `kestrel config print [--json] [--config FILE]` | канонический (или JSON) вид разрешённого конфига |
| `kestrel config default [--json]` | встроенный конфиг v2 по умолчанию |
| `kestrel config schema [--json]` | описание схемы конфига |
| `kestrel doctor [--json]` | проверка capabilities, netns, nftables, nfqueue, буферов |
| `kestrel selftest` | проверить конфиг и распарсить ruleset без изменений в ядре |

Дерево файлов и статусы (done/planned/merged) — [docs/tree.txt](docs/tree.txt);
его сверяет `tools/treecheck.py` в `scripts/check.sh`.

## Примеры и запуск

```bash
# 1) сборка release
cmake --preset release && cmake --build --preset release

# 2) проверка профиля без запуска
./build/release/kestrel config check --config examples/kestrel.toml
./build/release/kestrel probe --config examples/kestrel.toml --host youtubei.googleapis.com

# 3) foreground с логами (нужны CAP_NET_ADMIN/CAP_NET_RAW)
sudo ./build/release/kestrel run --config examples/kestrel.toml --log-level=debug

# 4) отладка на живом демоне
sudo ./build/release/kestrel status --json
sudo ./build/release/kestrel dump --last 10
sudo ./build/release/kestrel explain --packet tests/golden/cases/ipv4_tcp_tls_clienthello.txt
```

В `examples/kestrel.toml` профили для Discord (TLS + голосовой UDP), YouTube
(TLS + QUIC через IP-фрагментацию, **без** `quic-block`), SoundCloud и broad-список
(github/reddit/twitch/roblox/…). Списки — в `examples/lists/` (из твоих файлов).

Systemd-установка:

```bash
sudo ./packaging/install.sh
sudo systemctl start kestrel
journalctl -u kestrel -f
sudo ./packaging/uninstall.sh
```

## Флаги обхода

Единственный источник правды — [docs/flags.txt](docs/flags.txt), его сверяет
`tools/flagscheck.py` (enum'ы `StepKind`/`Fooling` не могут разойтись с документом).

**Сейчас работает (done, фаза 4):**

| Категория | Флаг | Что делает |
|---|---|---|
| шаг | `split` | режет payload на 2+ TCP-сегмента по `abs:N`/`sni`/`host` ± N |
| шаг | `disorder` | шлёт хвост раньше головы |
| шаг | `ipfrag` | IPv4-фрагментация (граница 8 байт); IPv6 — фаза 6 |
| шаг | `fake` | decoy-пакет перед реальными байтами; `ttl` + набор fooling |
| шаг | `drop` / `accept` | терминальные решения |
| слой | `ttl` | hop-limit кламп (никогда не единственная защита) |
| слой | `badsum` | битая L4-чексумма |
| слой | `badseq` | out-of-window sequence |
| слой | `md5sig` | TCP MD5 option (kind 19) |
| fake | `source=real-ch` | fake из перехваченного ClientHello (JA3/JA4-совместимо) |
| fake | `sni=...` | подмена SNI в real-ch fake с пересчётом длин |
| fake | `dupsid` | сохранить реальный SessionID |
| шаг | `tlsrec` | ClientHello → две валидные TLS-записи |
| шаг | `quic-block` | дроп UDP/QUIC → клиент уходит на TCP |
| шаг | `multisplit` | несколько `split` + `disorder` по всему ClientHello | крипто-валидный fake QUIC Initial (SNI) + IP-фрагментация; SNI-матчинг QUIC |
| шаг | `tamper` | порча байта UDP/TCP payload (сервер дропает, DPI видит) |
| шаг | `oob` | URG-байт вне окна (DPI видит, сервер отбрасывает) |
| fake | `delay` / `padencap` / `set`/`unset` | пауза перед реальными сегментами / padding в CH / явные TCP-флаги |
| класс DPI | `dpi="checksum-aware\|reassembling\|stateless\|ech"` | адаптация стратегии под поведение DPI |
| слой | `ts` / `datanoack` / `badack` | timestamp назад / снять ACK / сдвинуть ack_seq |

**Запланировано:** фаза 6 — `oob`, `tlsrec`, `wssize`, `mss`, fooling
`datanoack`/`ts`/`badack`, опции fake (`delay`, `source=real-ch`, `dupsid`,
`padencap`, `tcp-flags`), классы DPI (`checksum-aware`, `reassembling`,
`stateless`, `ech`), `probe`; фаза 7 — `tamper`, `quic-block`.
| `kestrel explain (--hex | --packet) [--json]` | прогнать один пакет и объяснить решение |
| `kestrel probe --host H [--port N] [--json]` | офлайн: какая стратегия/план выбраны для хоста |
| `kestrel status [--json]` | живое состояние демона через ctl-сокет |
| `kestrel dump [--last N] [--json]` | последние решения живого демона |
| `kestrel version` | версия, git-хеш, тип сборки, `schema_version` |
| `kestrel help [command]` | помощь |

Глобальные флаги до команды: `-v`/`-vv`, `-q`, `--format=pretty|plain|json`,
`--log-level=…`, `--no-color`. Флаги конфига: `--table`, `--queue-out`,
`--queue-in`, `--fake-ttl`, `--fail-closed`.

Exit codes: `0` ok, `1` usage/config, `2` capabilities, `3` nftables, `4` nfqueue,
`5` selftest, `75` runtime.

## Устройство проекта

```
src/app/        жизненный цикл, CLI, команды, ctl, reload, netmon
src/configs/    модель конфига (контракт), слои, валидация, дамп, CLI-адаптер
src/log/        уровни, события, форматтеры, sink'и, ring buffer (позже)
src/util/       базовые примитивы: result, bytes, str, time, checksum, rand, …
src/nfqueue/    nftables-транзакции, nfq-очереди, raw_emit, shield  (фаза 1+)
src/packets/    L3/L4: разбор, сборка, пересчёт, flow                (фаза 2, готово)
src/l7/         TLS/HTTP парсеры, reassembly                        (фаза 3, готово)
src/split/      геометрия разрезов                                  (фаза 4)
src/desync/     fake, блобы, fake_guard                              (фаза 4, готово)
src/engine/     потоки, матчинг, pipeline/HOLD (фаза 3), стратегии (фаза 5)
src/nfqueue/    nfq, nftables, raw_emit, shield, stats              (фаза 1)
src/capture/    black box, pcapng, аннотации                        (фаза 5)
tests/          unit, golden, netns (без root), integration, fuzz, soak, bench
packaging/      systemd unit, sysusers/tmpfiles, install/uninstall
docs/           архитектура, ADR, systemd, troubleshooting
tools/          sizecheck, layering, blobgen, pcapdiff
```

## Принципы, которые нельзя ломать

- **Тесты раньше фич.** `scripts/check.sh` зелёный после каждого шага; netns-стенды
  появятся на фазе 1, до любого перехвата трафика.
- **Конфиг заморожен.** `cfg_model` меняется только аддитивно, со сменой
  `schema_version` и новым ADR. Ошибка конфига — с точным путём поля.
- **Никаких «файлов на 3k строк».** Жёсткий предел 1200 проверяется CI.
- **Инвариант фейка.** Фейк не должен приниматься сервером; слои защиты и детектор
  утечки описаны в архитектуре.
- **Fail-open по умолчанию.** Упавший демон не должен оставлять сеть без трафика.

## Дорожная карта

Фазы 0–4a закрыты: скелет, pass-through, пакеты, L7 с HOLD/replay и split через
DROP+RAW. Далее фаза 4b — fake + fake_guard (TTL/чексумма/seq/MD5/notrack) и shield,
затем фаза 5 — стратегии/fallback; фазы 6–8 — см. [docs/architecture.md](docs/architecture.md) §15.

## Установка под systemd

Кратко: `sudo ./packaging/install.sh`, затем `systemctl enable --now kestrel`.
Подробности (логи, `doctor`, capabilities, отладка, удаление) — в
[docs/systemd.md](docs/systemd.md).

## Чего пока нет

Стратегии/fallback (фаза 5), QUIC (фаза 7), автоподбора стратегий
(фаза 8), Windows и non-systemd init-систем (сознательно вне v1).
