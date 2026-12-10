# Changelog

Формат: [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/).
Версии: `MAJOR.MINOR.PATCH`; до v1.0 контракт конфига версионируется отдельно
(`schema_version`).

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
