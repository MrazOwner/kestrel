# Kestrel

Демон обхода DPI для Linux на уровне пакетов: перехватывает соединения через
nftables/NFQUEUE, пересобирает первые пакеты потока (split, disorder, fake, …) так,
чтобы DPI не распознал соединение, а сервер получил валидный TCP-поток.

Архитектура и принятые решения — в [docs/architecture.md](docs/architecture.md),
процесс изменения контрактов — в [docs/decisions/README.md](docs/decisions/README.md).

**Статус:** фаза 0 (скелет) завершена. Перехвата трафика ещё нет — это фаза 1.

## Что уже работает

- Сборка CMake + Ninja с `-Wall -Wextra -Wpedantic -Werror -fno-exceptions -fno-rtti`.
- CLI с субкомандами и стабильными exit codes (см. ниже).
- Замороженный контракт конфига `schema_version = 1`: модель, слои, валидация
  с точными путями полей, канонический дамп и стабильный хеш.
- Логи: уровни, подсистемы, стабильные event-id, форматы `pretty`/`plain`/`json`.
- Юнит-тесты (29) и интеграционные тесты CLI, `.sh`-гейты CI.
- Гейты: размер файла (≤1200 строк), правило слоёв по `#include`, clang-format.

## Требования

- Linux (Arch проверен), CMake ≥ 3.25, Ninja.
- Компилятор с C++23: GCC ≥ 14 (проверено на 16.2), Clang ≥ 19.
- `python3` для гейтов, `clang-format` для проверки формата, `git` для версии в `--version`.

## Быстрый старт

```bash
./scripts/build.sh                    # configure + build (build/debug/kestrel)
./build/debug/kestrel --version
./build/debug/kestrel config check    # валидация конфига: "ok"
./build/debug/kestrel config print    # канонический вид конфига
./build/debug/kestrel run --dry-run   # собрать конфиг и выйти
```

## Разработка

```bash
./scripts/check.sh          # после каждого изменения: сборка, гейты, тесты, формат
./scripts/hooks-install.sh  # один раз: pre-commit с check.sh
./scripts/fmt.sh            # отформатировать код
./scripts/ci.sh             # полный прогон: check + ASan/UBSan сборка и тесты
./scripts/run.sh            # собрать и запустить kestrel с аргументами
```

## CLI (фаза 0)

| Команда | Что делает |
|---|---|
| `kestrel run [--dry-run]` | запуск демона; в фазе 0 поддерживается только `--dry-run` |
| `kestrel config check` | провалидировать конфиг, вывести `ok` |
| `kestrel config print [--json]` | канонический (или JSON) вид разрешённого конфига |
| `kestrel config default [--json]` | встроенный конфиг по умолчанию |
| `kestrel config schema [--json]` | описание схемы конфига |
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
src/packets/    L3/L4: разбор, сборка, пересчёт, flow                (фаза 2)
src/l7/         TLS/HTTP парсеры, reassembly                        (фаза 3)
src/split/      геометрия разрезов                                  (фаза 4)
src/desync/     техники + fake_guard                                (фаза 4)
src/engine/     матчинг, стратегии, план, fallback, explain         (фаза 5)
src/nfqueue/    nfq, nftables, raw_emit, shield, stats              (фаза 1)
src/capture/    black box, pcapng, аннотации                        (фаза 5)
tests/          unit, golden, netns, integration, fuzz, soak, bench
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

Фаза 0 — скелет (готово). Далее: фаза 1 — nft-менеджер, pass-through очередей
out/in, raw_emit, `doctor`/`selftest`, netns-гейты; фазы 2–8 — см.
[docs/architecture.md](docs/architecture.md) §15.

## Чего пока нет

Перехвата и десинка (фазы 1–5), QUIC (фаза 7), автоподбора стратегий (фаза 8),
Windows и non-systemd init-систем (сознательно вне v1).
