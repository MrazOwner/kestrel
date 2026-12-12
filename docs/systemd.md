# Kestrel под systemd

Демон работает в foreground (`kestrel run`), PID-файла нет. `Type=notify`:
systemd ждёт `sd_notify(READY=1)` после установки правил, `WATCHDOG=1` из
главного цикла и `STATUS=`; при остановке демон шлёт `STOPPING=1`.

## Установка

```bash
sudo packaging/install.sh            # prefix /usr
sudo packaging/install.sh --dry-run  # показать шаги
```

Скрипт собирает release (если бинарника нет), ставит `bin/kestrel`, unit,
sysusers/tmpfiles, создаёт пользователя `kestrel`, делает `daemon-reload`.
Каталоги: `/var/lib/kestrel`, `/run/kestrel`, `/var/log/kestrel`.

## Управление и логи

```bash
sudo systemctl enable --now kestrel
systemctl status kestrel
journalctl -u kestrel -f
kestrel doctor
```

`reload` (SIGHUP) перечитывает конфиг; `status` показывает `STATUS=` и watchdog.
`doctor` проверяет capabilities, nftables, NFQUEUE, host netns, чужие очереди.

## ExecStopPost и двойная очистка

По SIGTERM демон сам снимает правила и дочитывает очередь. Если процесс упал
или получил SIGKILL, таблицу уберёт `ExecStopPost=-/usr/bin/nft 'destroy table
inet kestrel'`. `destroy` идемпотентна, префикс `-` не даёт ошибке очистки
пометить юнит как failed. Вручную: `nft destroy table inet kestrel`.

## Restart=on-failure

Перезапуск только при падении, watchdog-таймауте или ненулевом коде выхода:
штатный `systemctl stop` не должен приводить к рестарту. `WatchdogSec=30`:
демон шлёт `WATCHDOG=1` из главного цикла, зависание вызывает рестарт.

## Capabilities

Нужны `CAP_NET_ADMIN` (nftables/NFQUEUE) и `CAP_NET_RAW` (raw-сокеты).
`AmbientCapabilities` сохраняет их после setuid на `kestrel`, а
`CapabilityBoundingSet` ограничивает набор. Демон работает в host network
namespace, поэтому `PrivateNetwork=` отсутствует.

## Отладка без systemd и удаление

Остановите юнит (`sudo systemctl stop kestrel`) и запустите foreground:
`sudo /usr/bin/kestrel -vv run`. Без `NOTIFY_SOCKET` `sd_notify` — no-op,
Ctrl-C/SIGTERM завершает штатно. Не запускайте копию вместе с юнитом —
конфликт за таблицу nftables и NFQUEUE. Удаление: `sudo packaging/uninstall.sh`
(останавливает юнит, удаляет файлы и таблицу `inet kestrel`); данные в
`/var/lib/kestrel` и `/var/log/kestrel` сохраняются — удалите вручную.

## Control socket

The unit sets KESTREL_SOCKET=/run/kestrel/kestrel.sock so that the daemon and
local clients use one stable path. The socket is world-connectable because
kestrel status and kestrel dump must work from the normal user session.
RuntimeDirectoryMode=0755 lets clients see the socket.
