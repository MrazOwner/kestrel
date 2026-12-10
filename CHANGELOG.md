# Changelog

Формат: [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/).
Версии: `MAJOR.MINOR.PATCH`; до v1.0 контракт конфига версионируется отдельно
(`schema_version`).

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
