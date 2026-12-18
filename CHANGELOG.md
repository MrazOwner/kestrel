# Changelog

Формат: версия — заголовок второго уровня, ниже по одной строке на изменение.
Без подробностей и цифр: подробности в git-истории.

## Как обновляем версии

- MINOR (0.26.0) — нормальное обновление: новая функциональность или заметное
  изменение поведения.
- PATCH (0.25.1) — только исправления, без новых возможностей.
- MAJOR — несовместимое изменение CLI или контракта конфига.
- Один мелкий фикс версию не поднимает: правки копятся в Unreleased, релиз
  делается, когда набирается что-то значимое.

## Unreleased
- all-best: возвращена проверенная база udp-morph (ttl [5, 8], без pulse/mutate/auto_ttl) и ускорен voice guard (800ms / 2s / 20)
- pulse, mutate и auto_ttl остаются доступными экспериментально; включать по одному после стабилизации

## 0.31.1
- auto_ttl: зонды с разным TTL и разбор ICMP Time Exceeded (v4/v6), привязка по UDP length, кеш на подсеть
- auto_ttl: расчёт TTL по приватным/CGNAT хопам провайдера; fallback на ttl из пула
- all-best: включён auto_ttl для Discord voice; nft забирает ICMP time-exceeded
- счётчики auto_ttl_probes/replies/learned/fallbacks в kestrel status

## 0.31.0
- udp-morph: периодический pulse=... и pulse_count=... (упреждающий перевзвод без ожидания voice_guard)
- udp-morph: mutate="offset:length, ..." — случайная мутация байт в каждой fake-копии (STUN Transaction ID и payload)
- all-best: voice_pool получил mutate, pulse и ttl [4, 6]; all-best-inline обновлён

## 0.30.0
- all-best: Discord voice переведён на udp-morph с пулом voice_pool и voice_guard
- blob_pool: поддержка blobs_hex для полностью встроенных пулов
- all-best-inline: пул blob'ов встроен в конфиг

## 0.29.1
- kestrel-menu: пути blob_pool переписываются и копируются в /etc/kestrel/files при применении конфига

## 0.29.0
- udp-morph: пул blob'ов для UDP-fake с режимами random/sequence/weighted, диапазонами repeats/udplen/ttl и ротацией по voice_guard
- udp-morph: экспериментальный профиль examples/ab/udp-morph-voice.toml

## 0.28.0
- tlsrec: on-path разбиение TLS-записи с трансляцией TCP seq/ack (экспериментально, не в all-best)
- tlsrec: входящая очередь ограничена flow через nft-сеты tlsrec_flows4/6
- tlsrec: трансляция SACK и счётчики tlsrec_flows/seq/ack rewrites
- tlsrec: host e2e тест scripts/tlsrec-host-test.sh
- проверка tlsrec на реальном хосте: две TLS-записи и приём 200 КБ ответа

## 0.27.1
- all-best: Discord voice возвращён на udp-fake repeats=6 ttl=6 на каждом пакете
- voice guard и режим first оставлены как экспериментальные опции
- all-best: voice guard перевзводит fake до 20 раз на поток с cooldown 3 с

## 0.27.0
- voice guard: перевзвод udp-fake(first), если исходящий UDP идёт, а входящий затих
- udp-fake: режим first отправляет fake только на первом пакете UDP-потока
- soundcloud: playback.media-streaming.soundcloud.cloud и *.soundcloud.cloud добавлены в список и автотест
- soundcloud: удалён неразрешающийся cf-hls-opus-media.sndcdn.com; auto пропускает такие test_hosts с предупреждением
- discord voice: добавлен диапазон 66.22.216.0/23
- all-best: Discord voice переведён на udp-fake с режимом first

## 0.26.0
- kestrel-menu: управление сервисом (запуск, остановка, рестарт, enable, disable, установка)
- kestrel-menu: применение профилей конфигов с проверкой и перезапуском демона
- kestrel-menu: живой статус демона через control socket и статус systemd
- kestrel-menu: настройки цвета и графики, сохраняются между запусками
- kestrel-menu: случайный спрайт kestrel при запуске, r — другой спрайт
- kestrel-menu: kitty graphics с запасным half-block
- kestrel-menu: анимация логотипа (плавное парение), переключатель в Settings
- docs: новый README с двумя способами запуска, CLI и проверенными стратегиями
- docs: справочник по конфигу и DSL в docs/configuration.md
- install.sh: установка одной командой из GitHub со сборкой, конфигом, меню и запуском
- QUIC: реалистичный fake Initial с ALPN h3, transport parameters и key_share
- quic-desync: аргумент alpn и пример examples/ab/quic-realistic.toml
- lab: сценарий quic_realistic_initial проверяет расшифровку fake, его дроп и доставку только реального Initial
- windows: минимальный backend на WinDivert вне nftables/NFQUEUE, сборка по CMake, запуск all-best в foreground
- docs: инструкция по сборке и ограничения Windows-версии
- windows: отдельный текстовый файл BUILD-WINDOWS.txt со сборкой для тестеров
- windows: build-windows.bat и run-windows.bat, WinDivert перенесён в src/windows/third_party/windivert
- windows: сборка находит любую версию Visual Studio/Build Tools через NMake
- windows: WinDivert 2.2.2-A и лицензия добавлены в src/windows/third_party
- windows: исправлены MSVC-совместимость (includes, API WinDivert) и добавлена сборка через GitHub Actions
- engine: несколько fake-шагов в одной стратегии и payload pattern у fake
- ab: SoundCloud-кандидаты, включая перевод быстрого zapret-рецепта
- all-best: SoundCloud переведён с ipfrag на fake + multisplit/disorder
- run: необязательный --flush-conntrack очищает conntrack при выключении
- QUIC: udplen для fake UDP-датаграмм и Initial; ClientHello ближе к Chrome
- QUIC: application_settings, GREASE key share и расширенный список signature algorithms
- kestrel: test требует --config (через запущенный Kestrel) или --baseline (напрямую)
- kestrel-menu: экран Test с выбором профиля и расширенным списком доменов в ~/.config/kestrel-menu/domains.txt
- auto: перебор кандидатов для одной strategy.* с замером TLS, backup и откатом
- auto: ступенчатые попытки, provider-overlay и results, расширенная база SoundCloud
- auto: медиа-хосты SoundCloud в проверке, понятный выбор лучшего кандидата
- auto: автоматический запуск в отдельной сети при работающем Kestrel
- auto: --isolated, --stop-service и установка scripts/auto-isolated.sh
- kestrel-menu: исправлено падение при смене цветовой схемы
- kestrel-menu: свой диалог ввода sudo-пароля вместо выхода из интерфейса
- kestrel-menu: при установке конфига списки и блобы копируются в /etc/kestrel/files
- kestrel-menu: запуск демона в foreground с выбранным конфигом
- kestrel-menu: start, enable и restart сами ставят пакет, если юнита нет
- kestrel-menu: лог установки показывается в Diagnostics при ошибке
- kestrel-menu: Overview и Service объединены в один экран Status
- kestrel-menu: Diagnostics стал просмотрщиком журнала с прокруткой
- systemd: демон и локальные клиенты используют один сокет /run/kestrel/kestrel.sock
- исправлено: статус показывал disabled, потому что демон писал сокет под своим uid
- kestrel-menu: экран Auto — профиль, стратегия, провайдер, результаты и применение кандидата
- kestrel-menu: реальные обновление и откат из GitHub-тегов со сборкой, проверкой версии и health-check
- kestrel-menu: версия берётся из бинарника, список версий строится по тегам; макеты update/rollback удалены
- auto: Discord RTC через udp_rtc, автоопределение голосового endpoint и --rtc-endpoint
- auto: --apply-id для принудительного применения кандидата
- kestrel test: UDP STUN и Discord IP Discovery пробы
- auto: исправлена потеря владельца конфига при применении от root
- fix: IPv4 CIDR-списки сравнивались по всем IPv4-адресам
- Discord voice: Google-диапазоны голосовых серверов и TCP-порты 2053/2083/2087/2096/8443
- all-best: Discord voice переведён на udp-fake с repeats=4
- install.sh: устанавливает kestrel_update.py и auto-isolated.sh

## 0.25.0

- добавлен шаг udp-fake с захваченным payload для Discord RTC
- распознавание stun и rtp поверх UDP
- проверенный профиль Discord с fake для голоса и STUN
- исправлено медленное подключение к голосу Discord

## 0.24.0

- добавлен шаг multisplit, работает вместе с disorder и seqovl
- рабочий профиль Discord из best.conf

## 0.23.1

- сегменты stream-планов режутся по 1200 байт для MTU 1280
- passthrough больше не считается ошибкой плана
- checksum-сценарии срабатывают по битой сумме, а не по TTL
- счётчик fake-пакетов берётся из движка
- лаборатория работает под sudo и в user/net namespace

## 0.23.0

- seqovl в stream-планах с decoy-сегментом
- лабораторные сценарии seqovl для string и reassembling

## 0.22.0

- маркеры разрезов sld, midsld, endhost и их смещения
- исправлен разбор SLD с составными зонами (co.uk)

## 0.21.2

- исправлен split на большом ClientHello (ML-KEM): добавлен stream fallback
- исправлен reassembling-симулятор на сегментах в обратном порядке

## 0.21.1

- tlsrec больше не применяется на пути, потому что ломает TCP seq
- примеры переведены на length-preserving multisplit

## 0.21.0

- заложена основа stream-режима для всего ClientHello
- tlsrec работает по всему ClientHello, а не по первому сегменту

## 0.20.0

- локальная DPI-лаборатория: клиент, сервер и DPI
- сценарии доменов, netem и MTU 1280
- документация лаборатории и ожидаемых результатов

## 0.19.0

- multisplit по всему потоку с обратным порядком
- позиции sni_mid и host_mid
- YouTube и SoundCloud переведены на рабочий рецепт

## 0.18.0

- QUIC-крипто: SHA-256, HMAC, HKDF и AES-GCM
- расшифровка Initial и извлечение SNI
- крипто-валидный fake Initial
- QUIC матчится по домену, а не только по IP

## 0.17.0

- quic-desync: fake Initial и IP-фрагментация настоящего
- шаги QUIC в конфиге

## 0.16.0

- шаги wssize и mss
- wildcard-домены в списках
- реальные списки для YouTube, SoundCloud, Discord и MSS

## 0.15.0

- QUIC и UDP: l7, диапазоны портов, quic-block
- IP-фрагментация и tamper для UDP
- netns-стенд QUIC

## 0.14.0

- kestrel probe для офлайн-проверки профиля
- классы DPI: stateless, reassembling, checksum-aware, ech
- опции fake: delay, padencap, TCP-флаги

## 0.13.0

- шаги tlsrec и oob
- слои fake: ts, datanoack, badack и свой pattern
- netns-стенд для новых техник

## 0.12.0

- fake ClientHello из захваченного, с подменой SNI
- проверка, что fake не доходит до сервера

## 0.11.0

- контракт конфига v2: TOML, списки и pipeline-DSL
- матчинг по домену и сети
- стратегия из строки и команды config

## 0.10.0

- шаги ttl, dup и seqovl
- повтор fake-пакетов

## 0.9.0

- IPv6-фрагментация
- слои fake: ipid, hopbyhop и hopbyhop2
- фильтр инжектированных RST и ICMP redirect на ingress
- fallback для ECH и потоков без SNI

## 0.8.0

- аннотированный pcapng и blackbox без libpcap
- ctl-сокет и команды status и dump

## 0.7.0

- профиль стратегий, fallback по хосту, reason codes и счётчики
- kestrel explain для одного пакета без root

## 0.6.1

- flags.txt и гейт соответствия флагов коду

## 0.6.0

- src разделён на split, desync, l7, packets и nfqueue
- IPv4-фрагментация
- tree.txt и гейт дерева исходников

## 0.5.0

- fake guard с обязательным слоем, из-за которого сервер отбрасывает fake
- щит дропает ответные RST и ICMP и ловит утечки fake
- notrack для fake-пакетов
- исправлен use-after-scope в сборке MD5-опции
- fake_ttl = 0 наследует глобальный TTL

## 0.4.0

- split: позиции, disorder и нарезка по MTU
- планы drop и raw с повтором на ретрансмитах
- исправлена ошибка IPv4 pseudo-header, ломавшая все TCP и UDP-чексуммы

## 0.3.0

- L7: ClientHello с SNI и ECH, Host из HTTP, реассемблинг потока
- таблица потоков, матчинг стратегий и hold-очередь
- увеличен таймаут hold, чтобы не терять крайние сегменты

## 0.2.0

- разбор IPv4, IPv6, TCP и UDP и сборка пакетов
- golden-фикстуры и проба GSO
- исправлена длина IPv4-пакета без заголовка
- исправлено падение на больших GSO-агрегатах

## 0.1.0

- менеджер nftables и генератор правил
- nfqueue pass-through с двумя очередями и чистой остановкой
- демон с signalfd и уведомлением systemd
- команды doctor и selftest
- netns-тесты pass-through и очистки после краха
- systemd-юнит и скрипты установки
- исправлена запись в освобождённый объект из callback nfqueue

## 0.0.1

- CMake-пресеты и строгие флаги компилятора
- диспетчер команд со стабильными кодами выхода
- контракт конфига v1 с валидацией и каноническим дампом
- уровни логов, подсистемы и json-формат
- гейты размера, слоёв и формата
- процесс ADR
