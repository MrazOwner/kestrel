# Kestrel — архитектура

**Статус:** фазы 0–4 завершены, фаза 5a — движок решений, фаза 5b — диагностика,
фаза 6a — IPv6-специфика и ответный фильтр, фаза 6b — техники ttl/dup/seqovl, фаза 6c — конфиг v2 (ADR-7), фаза 6d — fake из реального ClientHello,
фаза 6e — оставшиеся техники (tlsrec/oob/ts/datanoack/badack/pattern),
фаза 6f — diagnostics/finalization (probe, DPI-классы, delay/padencap/tcp-flags),
фаза 7 (MVP) — QUIC, затем база техник закрыта (`wssize`/`mss`):
скелет, pass-through, пакеты, L7 (+HOLD/replay), split через DROP+RAW, fake +
fake_guard + shield + детектор утечки, компилируемый профиль, per-host fallback,
reason codes, `kestrel explain`, ctl-сокет (`status`/`dump`), аннотированный
pcapng и blackbox-кольцо, IPv4+IPv6-фрагментация, слои `ipid`/`hopbyhop`,
фильтр инжектированных RST/ICMP redirect, ECH/no-SNI fallback, техники
`ttl` (rewrite hop limit), `dup` (низкий TTL у дубликатов), `seqovl`
(префикс с seq-N) и `fakeopt:repeats`; конфиг v2: `[lists]` (домены/CIDR/файлы),
`[strategy.<name>]` с DSL `do`, `--config`/`--do`, компиляция списков в ноль
аллокаций, обратимый dump, ADR-7; fake `source=real-ch`: копия реального
ClientHello с рандомизацией ClientRandom/SessionID и подменой SNI с пересчётом всех
длин (`l7_tls_build`), `fakeopt:dupsid`, `fakeopt:sni`; техники `tlsrec` (две
валидные TLS-записи), `oob` (URG-байт вне окна), слои `ts`/`datanoack`/`badack`,
`fakeopt:fakedsplit-pattern` (кастомный payload fake); netns-стенд `techniques`
проверяет, что сервер получает валидный ClientHello/поток, а на проводе видны
ожидаемые мутации. Фаза 6f: `kestrel probe --host` (офлайн-проверка профиля без
сети/root), классы DPI (`dpi=` у стратегии: checksum-aware заменяет badsum на
md5sig, reassembling предпочитает tlsrec, stateless отключает fake, ech матчит
только ECH), `delay`/`padencap`/`tcp-flags` у fake. Инвариант «фейк не принимается сервером» проверяется
трёхнэймспейсным стендом. Документ — единственный источник правды по архитектуре.
Решения помечены **ADR-1…ADR-8**; менять их можно только через новую запись с причиной,
а не «потому что не обходится».

---

## 1. Что это

Kestrel — Linux-демон обхода DPI на уровне пакетов: перехватывает соединения через
nftables/NFQUEUE, пересобирает первые пакеты потока (split/disorder/fake/…) так, чтобы
DPI не распознал соединение, а сервер получил валидный TCP-поток.

**Цели v1:** Linux, локальная машина, TCP (TLS/HTTP), systemd, профили стратегий,
гарантия непринятия фейка + детектор утечки, диагностика (explain/capture), тесты на `.sh`.

**Non-goals, которые нельзя решить локально** (заявляем честно, чтобы не обещать):
блокировка по IP, «16 КБ»/белые списки хостингов, MITM-TLS, активное зондирование на
стороне сервера. Первый коннект к заблокированному хосту мы можем проиграть: пакетный
демон не может переподключиться за приложение (в отличие от SOCKS-прокси), поэтому
работает кэш стратегий по host и cooldown, а не «ретрай сейчас».

---

## 2. Инварианты

1. **Фейк не принимается сервером.** Многослойно: hop-limit + битая L4-сумма + out-of-window
   seq + опционально TCP MD5 + `ct notrack` + shield. TTL-only не считается защитой.
2. **Демон не ломает сеть.** `FAIL_OPEN` + `queue ... bypass` + `maxlen` + контроль `/proc`
   счётчиков; `--fail-closed` только явно. Порядок старта/остановки строго определён.
3. **Порядок TCP-потока не нарушается.** Одна очередь на хук → один поток; никакого fanout.
4. **Горячий путь без побочных эффектов:** ни аллокаций, ни блокировок, ни файлов, ни DNS,
   ни логов. Только счётчики и lock-free кольцо.
5. **Самодостаточный бинарник:** блобы вшиты, конфиг опционален, никаких `etc`-папок.
6. **Файл ≤ 900 строк (мягко), ≤ 1200 (жёстко), CI-гейт.** `.h` рядом с `.cc`.
7. **Любая мутация TCP-прозрачна для ядра:** тот же диапазон seq покрыт, длины валидны.
   Нарушение плана — не assert, а runtime-guard с откатом в ACCEPT.
8. **Ошибка не бывает молчаливой:** reason code + `hint`, exit code, откат.
9. **Парсеры ограничены итеративно:** лимиты на цепочки IPv6 ext, TLS extensions, QUIC-фреймы.
10. **Память ограничена:** flow table, reasm-буферы, emissions, shield, кольца логов/капчура.
11. **Все ограничения ядра — в коде, а не в голове:** см. §6 (список запрещённых мутаций).
12. **Никаких «Done» после первого пакета:** состояние по диапазонам seq (см. §7).

---

## 3. Язык и правила

**C++23 restricted** (ADR-1). Разрешено: RAII, `span`, `vector`, `string_view`, `expected`,
`enum class`, `constexpr`. Запрещено: exceptions, RTTI, `iostream`, `new`/`malloc` в
горячем пути, `std::function`/`shared_ptr` в per-packet, глобальное изменяемое состояние.
Флаги: `-std=c++23 -Wall -Wextra -Wpedantic -Werror -fno-exceptions -fno-rtti`,
PIE, stack-protector, FORTIFY, ASan/UBSan в Debug. clang-tidy в CI.
Стиль: `snake_case`/`PascalCase`/`k_`-константы, 100 колонок, функции ≤ 60 строк.
`main.cc` ≤ 80 строк — только dispatch.

---

## 4. Слои

```
app   (lifecycle, cli, commands, ctl, reload, netmon)
  │
engine (политика: match, strategy, plan, fallback, inbound, explain)
  │
core: packets · l7 · split · desync · quic · crypto · util
  │
nfqueue / capture / log (Linux-реализация исполнения и вывода)
```

Правило: `core` и `engine` не включают `<linux/*>`, `<sys/*>`, `<netinet/*>` и ничего из
`nfqueue/`. Проверяется `tools/layering.py`. `engine` не знает libnftables.

---

## 5. Модель исполнения (ADR-2, ADR-4)

### 5.1. Engine — дирижёр

`desync`/`split`/`l7`/`quic` — чистые функции без I/O. Engine решает и возвращает
**`Decision`**, а не «план на пакет»:

- `ACCEPT` — пропустить как есть (быстрый путь, 99% пакетов);
- `DROP_AND_EMIT` — дропнуть оригинал и отправить `emissions[]` (замены, фейки, dup) —
  основной режим для пакетов, которые мы десинхронизируем;
- `HOLD` — задержать пакет (сборка ClientHello из нескольких сегментов, §7);
- `REPLAY` — отпустить ранее задержанные пакеты (в рамках `HOLD`-сценария).

`emissions[]` — упорядоченный список: байты, kind (`fake`/`replacement`/`dup`),
seq-диапазон, задержка. Порядок задаёт engine, это и есть multisplit/disorder.

### 5.2. Исполнение: DROP + RAW (ADR-2, реализовано в фазе 4a)

Планы строятся в engine (`engine_steps`), исполняются в демоне: сначала отправляются
`emissions` через raw-сокеты, затем удерживаемым id выдаётся DROP/ACCEPT. Если отправка
хотя бы одного emission не удалась, план отменяется транзакционно: исходные пакеты
принимаются (connection), а не рвутся. Ретрансмиты ядра в пределах десинкаемого
seq-диапазона (TLP/fast retransmit после DROP) пересобираются тем же планом.

Почему не «вердикт с изменённым буфером»:

- вердикт **не может** менять `ihl`, IP-опции, MF/frag_off, IPv6 ext-headers, `payload_len` —
  значит целый класс техник (ipfrag, hopbyhop, ip-опции) невозможен;
- libnetfilter_queue 1.0.5 не отдаёт `NFQA_CT`, поэтому изменение длины ломает conntrack
  (нет `seq_adjust`) → INVALID;
- батч-вердикты не принимают payload → сегментированные GSO-пакеты нельзя обрабатывать пачкой;
- порядок «raw-инъекция → вердикт» держится только в пределах одной tx-очереди и ломается
  на `mq`/Wi-Fi.

Поэтому для всех модификаций: **оригинал дропается, нужные пакеты шлются raw-ом**. Это
делает порядок неважным (оригинала больше нет), снимает ограничения вердикта и не трогает
conntrack-окно. Вердикт-мутация остаётся только как оптимизация «дешёвых» случаев позже.

Цена: адреса/порты в вердикте не переписываем вообще; raw-пакет должен уйти с уже
NAT-нутым source (см. §6.1) и с правильного интерфейса.

---

## 6. Точки перехвата и ограничения ядра

### 6.1. Хук — postrouting после srcnat (ADR-3)

```
raw   -300  : наши raw-пакеты: meta mark & FAKE != 0 → ct notrack, accept
ct    -200
srcnat -100
postrouting 99/101 : перехват (после NAT!) → queue 0 (out)
input raw -300     : queue 1 (in) — только ответные RST/ICMP/SYN-ACK и наблюдения
```

Почему не `output mangle (-150)`: там ещё нет srcnat, и notrack-фейк уйдёт с приватным
source и умрёт. В postrouting мы видим уже NAT-нутый 5-tuple, знаем `IFINDEX_OUTDEV`.
Реализовано: egress-цепочка priority `101` (srcnat = `100`), ingress-цепочка priority
`raw` (`-300`).
Цена: адреса в перехваченных пакетах уже NAT-нуты — нам это и нужно; маршрут уже выбран,
менять адреса и нельзя и не нужно.

### 6.2. Две очереди

- **queue 0 (out, postrouting):** десинк исходящих. Правило с `connbytes`/`ct original packets`
  и повышенным окном только для первых пакетов; для HTTP/1.1 keep-alive может понадобиться
  весь порт 80.
- **queue 1 (in, input raw):** без неё не работает половина логики: autottl (нужен TTL
  входящего), детектор утечки (ACK, покрывающий fake seq), shield (RST/SYN-ACK/ICMP на наши
  фейки и TTL-exceeded с цитатой фейка), фильтр инжектированных DPI RST.

Оба хука обслуживает один epoll-поток.

### 6.3. Что ядро делает само, а что обязан я

- **ipfrag (фаза 4c):** IPv4-фрагментация реализована (`split_ip`), граница кратна
  8 байтам; IPv6-фрагментация — фаза 6.
- **GSO (проверено стендом, фаза 2):** без `NFQA_CFG_F_GSO` ядро на этом тракте отдаёт
  **агрегированные супер-пакеты** (наблюдались 32 КБ и 47 КБ с одним skb/id), а не
  MSS-сегменты. Значит «1 пакет = 1 план» неверно, дедуп фейков и state — по flow.
  Верхний случай ~64 КБ не влезает в netlink-сообщение целиком: payload приходит на 4 байта
  короче → парсер отвергает такой пакет как **truncated** (отдельный счётчик), а не malformed,
  и пропускает без мутаций. Для десинка это не важно: первые пакеты (SYN, ClientHello) малы;
  сплит больших агрегатов делается своим построением сегментов из payload.
  Буфер чтения nfqueue — 256 КБ, чтобы сообщение не обрезалось на recv.
- Захваченный исходящий skb может быть `CHECKSUM_PARTIAL` (CSUMNOTREADY) → инкрементальный
  пересчёт невозможен. **Любой изменённый пакет пересчитываем полностью** (IPv4 + TCP/UDP v4/v6).
  Это же снимает вопрос, досчитывает ли ядро что-то за нас: проверяем тестом в фазе 1.
- Вердикт **ничего не пересчитывает**.
- raw IPv4: ядро перезапишет `tot_len`, `check`, `saddr` (если 0), `id` (если 0); L4 не трогает →
  битая L4-сумма уходит как есть, битая IP-сумма невозможна. Длина > MTU egress → `EMSGSIZE`
  (PMTU не учитывается) → клампим сами; фрагментация для ipfrag — вручную.
- IPv6 raw: ничего не проверяется; `payload_len`/`nexthdr`/ext-headers — на нас.
- SO_MARK участвует в route lookup (`ip rule fwmark`) → используем выделенный бит + `SO_BINDTODEVICE`
  из `IFINDEX_OUTDEV`, иначе фейк уйдёт не через тот интерфейс.

### 6.4. nfqueue-дисциплина

- `queue ... bypass` = accept только когда обработчика нет; переполнение очереди —
  `kfree_skb`, поэтому обязательны `NFQA_CFG_F_FAIL_OPEN`, `maxlen` под бюджет, `SO_RCVBUF`
  под `rmem_max`, и мониторинг `queue_dropped`/`user_dropped` из `/proc`.
- Batch-вердикты — только ACCEPT/DROP (payload не поддерживается), id сравниваем wrap-safe;
  неизвестный id → `-ENOENT`, игнорируем.
- Правило-исключение для своих пакетов — **первым в цепочке**, иначе бесконечный requeue.
- Своя таблица `inet kestrel` + qnum конфигурируем (коллизия с Suricata → `EBUSY`).
- Установка одной транзакцией libnftables + read-back + rollback; детект дрейфа (кто-то
  сделал `nft flush ruleset` → защита выключена молча) → `doctor`/периодическая проверка.
- Старт: открыть raw/очереди → поставить правила. Стоп: снять rules → дочитать очередь
  ACCEPT → destroy queue → close → destroy table. При `kill -9` очередь дропается ядром,
  поэтому fail-open обязателен, а мусор убирается на следующем старте.

---

## 7. Flow state, L7 и HOLD/replay (ADR-4)

`FlowState` — не «флаг Done», а трекер:

- 5-tuple + направление, MSS из SYN/SYN-ACK, TTL/hop-limit первого входящего,
  seq/ack, счётчики пакетов/байт, время;
- **диапазоны применения**: `max_seq_sent`, `applied_ranges`, cutoff по seq/пакетам —
  иначе ретрансмит уйдёт непрерывным и DPI снова увидит поток;
- ожидающие фейки (для leak-детектора), щит-ожидания, кэш стратегии;
- лимиты: LRU + TTL + глобальный cap; дедуп фейков по seq; rate-limit фейков на flow.

**HOLD/replay (реализовано в фазе 3):** ClientHello с PQ-kyber занимает 2–3 сегмента,
SNI может быть в любом. Engine держит пакеты (HOLD в nfqueue), собирает CH
(`l7_reasm`, cap 16 КБ), выбирает стратегию по SNI/Host и отпускает задержанные id
(REPLAY = ACCEPT в исходном порядке). Таймаут ожидания — 200 мс; при таймауте, gap,
malformed или переполнении буфера — немедленно отпустить без мутаций (лучше
пропустить, чем порвать). Паттерны хостов в стратегии: точное совпадение или
поддомен ("example.com" матчит "cdn.example.com"), пустой список = любой хост.

**L7Info v2:** `proto, alpn, sni?, sni_kind: plain|ech_outer|none, ech, ch_off, ch_len,
ch_complete, quic_version, dcid`. Матчинг: SNI **или** ipset/IP **или** «SNI недоступен»
(ECH/GREASE) — с v1, иначе ECH = полный отказ обхода. Для ECH фейк с подменённым SNI
бесполезен: только split/disorder/seqovl.

**Fake мимикрирует под реальный CH** (иначе статичный блоб = новый фингерпринт):
`l7_tls_build` умеет строить фейк из настоящего CH (подмена SNI, padding, порядок опций,
TS первой опцией как у Linux). Статичные блобы — дефолт, шаблон из реального CH — флаг.

---

## 8. Fake, shield, autottl

### 8.1. fake_guard (единственные ворота)

`approve(candidate, flow) → ApprovedFake | reject`, слои: hop-limit (кламп/auto),
битая L4-сумма (если стратегия не требует валидной), out-of-window seq, TCP MD5 option,
`ct notrack` через mark, регистрация shield-ожидания. Дефолт TCP: `badsum+md5sig+badseq+ttl`.
Стратегия может объявить «класс DPI» (валидирует ли чексумму): тогда badsum выключается,
включаются ts/badseq/md5. Ослабление слоя — WARN в лог.

### 8.2. Детектор утечки

TCP: ACK, покрывающий fake seq (нужна queue 1). QUIC: ответ в SCID фейка. Реакция:
`WRN fake.reached_server flow=… layer=…` + счётчик + авто-эскалация по флагу.

### 8.3. Shield (queue 1)

Ожидания с RTT-таймером: дропаем RST/SYN-ACK/ICMP, адресованные нашим фейкам;
отдельно — ICMP TTL-exceeded с цитатой фейка; отдельно — RST «от DPI» (аномальный
ACK/TTL) и HTTP-редирект на чужой SLD. Не глобально: только по зарегистрированным
ожиданиям/ct-скоупу, иначе убьём легитимные закрытия. `nf_conntrack_tcp_be_liberal=1`
рекомендуется (детектится `doctor`, не ставим молча).

### 8.4. autottl

Нужен TTL входящего → hops = base(64/128/255) − recv_ttl; при неоднозначности берём
наименьшую базу (ошибка = фейк умрёт раньше — safe fail). Кэш `IP → hops` с TTL и
инвалидацией по link/route change. Без входящего хука autottl на первом коннекте мёртв.

### 8.5. Fallback и «наказание»

Сигналы провала: RST, ретрансмиты одного seq, таймаут, TLS alert, отсутствие ServerHello,
редирект. Кэш по host (host+ip+port+l7, TTL 28ч), **cooldown/backoff и лимит попыток на
IP/host**: агрессивные повторы провоцируют бан IP у DPI. Первый коннект может проигрываться —
это заявлено в UX.

---

## 9. Конфиг (ADR-5, ADR-7)

- `cfg_model` — контракт: только аддитивно, `schema_version` обязателен,
  изменение схемы = ADR. Текущая версия — **2** (ADR-7): `[lists]`,
  `[strategy.<name>]`, pipeline-DSL `do`; v1 отклоняется с миграционной ошибкой.
- Цепочка: layers (defaults ← file ← env ← CLI, у каждого значения `source`) →
  `cfg_compile` → immutable `CompiledConfig` (+ `cfg_hash`). Engine видит только compiled.
- Два класса полей: `reloadable` и `restart_required`; SIGHUP при затронутом restart-классе
  → `WRN cfg.restart_required fields=[…]`, старый конфиг продолжает работать.
- Ошибки с местом: `file:line:col: message`, exit 1; DSL-ошибки указывают смещение
  внутри `do`; неизвестные ключи — ERR (не WARN: молчаливое игнорирование опаснее).
- Golden-конфиги (`tests/fixtures/config/`) + property `load(print(load(x))) == load(x)`.
- `kestrel config check|print|default|schema --json` — генерируется из модели.
- Матчинг списков компилируется: домены — сортированный lowercase-массив +
  суффиксный бинарный поиск; сети — группы по префиксу с маской и бинарным поиском;
  ноль аллокаций на пакет. При известном SNI решают доменные списки, IP/CIDR —
  только при пустом host (ECH/нет SNI).
- Стратегия — данные, закрытый словарь `do={split,disorder,ipfrag,fake,ttl,dup,seqovl,drop,accept}`;
  полный список техник, защитных слоёв fake и классов DPI со статусами и фазами —
  **[docs/flags.txt](../docs/flags.txt)** (проверяется `tools/flagscheck.py`: enum'ы
  `StepKind`/`Fooling` обязаны совпадать с ним);
  новая техника = новое значение, не новый формат. `fake_ttl = 0` у шага означает
  «наследовать глобальный `fake_ttl`» (диапазон 1..32).

---

## 10. Диагностика, логи, вывод

- **Reason codes** (`engine/reason.h`): `no_match, l7_unsupported, fake_rejected:{ttl,badsum,md5,seq},
  plan_invalid, fallback_exhausted, queue_overflow, shield_hit, ech_no_sni, hold_timeout`.
- **`kestrel explain (--hex DATA | --packet FILE) [--json]`** — прогоняет один
  IP-пакет через движок без root и печатает решение: reason code, flow, host,
  стратегию, число emissions, hint.
- **`kestrel status [--json]` / `kestrel dump [--last N] [--json]`** — живое
  состояние и последние решения через ctl-сокет (`KESTREL_SOCKET`, затем
  `$XDG_RUNTIME_DIR/kestrel.sock`); без root.
- **`run --capture FILE`** — аннотированный pcapng (LINKTYPE_RAW, комментарий на
  пакет: dir/reason/flow/host/strategy/emissions) + blackbox-кольцо в памяти;
  SIGUSR2 пишет `<FILE>.blackbox.jsonl`, файл pcapng пишется буферами между
  батчами nfqueue.
- **Black box:** кольцо последних ~4096 решений в памяти + crash-safe дамп `last.pcapng`/`last.jsonl`
  при фатальной ошибке/SIGUSR2. `kestrel dump --last 60s [--flow]`.
- **`kestrel capture --pcapng out [--tuple] --annotate`** — аннотации на пакет: strategy, verdict,
  emissions, reason (pcapng EPB comment), иначе Wireshark бесполезен.
- **`kestrel replay f.pcap`** — детерминированный прогон engine и diff решений (тот же путь, что golden).
- **`kestrel doctor`** — nft, nfnetlink_queue, capabilities, host netns, чужие очереди, rmem,
  `be_liberal`, дрейф правил.
- **CLI — субкоманды** (`app/cmd_*.cc` + таблица в `cli_dispatch`): `run, status, trace, capture,
  dump, explain, replay, selftest, doctor, config, version, cleanup`. `main.cc` ≤80 строк.
- **Логи:** уровни ERR/WRN/INF/DBG/TRC, теги, стабильные `event`-id (`log_event.h`), форматы
  pretty/plain/jsonl (schema:1), sinks stderr/файл/syslog, цвет только на tty, rate-limit,
  bootstrap-логгер до парсинга конфига. Приватность: `host_hash` по умолчанию, payload только
  `--log-payload`. `--version` печатает git hash, hash блобов, schema_version.

---

## 11. Жизненный цикл

1. bootstrap-лог → разбор CLI → `config check` → `flock` state-файла.
2. `doctor`-проверки (caps, netns, модуль), отказ с exit code и `hint`.
3. raw-сокеты → очереди out/in → nft одной транзакцией → read-back.
4. `sd_notify(READY=1)`, watchdog из epoll-цикла, `STATUS=` для systemctl.
5. Цикл: очередь out/in, signalfd, ctl-сокет, timerfd.
6. Стоп: `STOPPING=1` → снять rules → дочитать очередь → destroy → close.
   SIGTERM graceful, SIGHUP reload по §9, SIGUSR1 метрики, SIGUSR2 reopen/дамп.
7. Права: `CAP_NET_ADMIN`+`CAP_NET_RAW`, затем drop до `kestrel`; systemd unit
   `Type=notify`, `WatchdogSec`, `AmbientCapabilities`, `Restart=on-failure`, hardening
   (`ProtectSystem=strict`, `PrivateTmp`, `RestrictAddressFamilies`, без `PrivateNetwork`).
8. `--daemon` **не делаем**: только systemd + foreground (ADR-6).
9. `netmon`: link/route события → сброс autottl-кэша, перерезолв, WRN; старт без сети — ок.

---

## 12. Ограничения ресурсов

flow table (LRU+TTL, cap), reasm-буфер на flow (cap), emissions на решение (cap),
shield-ожидания (cap+таймеры), кольцо капчура (cap), кольцо логов (cap), fake rate-limit,
парсеры: лимиты итераций. Всё сбрасывается в метрики; ни один лимит не «тихий».

---

## 13. Структура файлов

Каноническое дерево со статусами — **[docs/tree.txt](../docs/tree.txt)** (единственный
источник правды). `tools/treecheck.py` в `scripts/check.sh` падает, если:

- в `src/` появился файл, которого нет в дереве;
- файл со статусом `done` отсутствует;
- файл со статусом `planned`/`merged` уже существует (значит статус устарел).

**Правило:** изменение дерева (добавили/убрали/слили файл) = правка `docs/tree.txt` +
обновление этого раздела + запись в CHANGELOG **в том же коммите**. Тихий дрейф запрещён.

| Каталог | Статус |
|---|---|
| `src/util`, `packets`, `l7`, `split`, `desync`, `engine`, `nfqueue`, `configs`, `app`, `log` | done (фазы 0–4) |
| `src/capture` | planned, фаза 5 |
| `src/crypto`, `src/quic` | planned, фаза 7 |
| `tests/`, `tools/`, `docs/`, `packaging/` | актуально |

Второй источник правды — **[docs/flags.txt](../docs/flags.txt)**: какие техники обхода
реализованы (`done`), какие запланированы и в какой фазе, что каждая делает на уровне
пакета, и какие защитные слои есть у fake. `tools/flagscheck.py` не даёт enum'ам
`StepKind`/`Fooling` и документу разойтись.

### 13.1. Отклонения от первоначального плана (осознанные)

| План | Факт | Причина |
|---|---|---|
| `nfqueue/shield.*` | `engine/engine_shield.*` | engine не может включать nfqueue (правило слоёв); матчинг RST/ICMP — чистая логика |
| `engine/engine.cc`, `app/lifecycle.cc` | жизненный цикл в `app/daemon.cc` | единственный потребитель, прослойка без пользы |
| `engine/engine_inbound.*` | pipeline + `engine_shield` | входящие обрабатываются там же, где принимаются решения |
| `l7/l7_tls_ech.*` | внутри `l7_tls_ch` | ECH — флаг расширения, отдельный файл не нужен |
| `configs/cfg_schema.*` | `schema_json` в `cfg_dump` | статическое описание без состояния |
| `desync/desync.cc` (реестр) | `engine_steps` диспатчит `split::Technique` | реестр без состояния — это switch, дублирование |
| `desync/blobs/` (бинарные блобы) | генератор TLS-блоба в `desync_blob` | один шаблон; `blobgen` вернём при добавлении снятых блобов |
| `nfqueue/nfq_loop`, `nfq_verdict` | выделены в отдельные файлы | приведено к плану в фазе 4c |
| `split/*` | `split.h/cc`, `split_offsets`, `split_tcp`, `split_ip`, `split_disorder` | приведено к плану; `ipfrag` добавлен как `StepKind` |

Всё остальное из плана либо реализовано, либо помечено `planned` с фазой в `docs/tree.txt`.

## 14. Тесты

- **netns с фазы 1**, не позже: passthrough, «убили -9 — сеть жива», дрейф правил,
  exit codes, реордер/TSO, queue overflow при `maxlen=8`, NAT-роутер, два NIC и `ip rule fwmark`,
  `link down/up`, shield против SYN-ACK/RST.
- **Главный:** `fake-not-delivered.sh`: A(client) — B(DPI-симулятор: nft/raw log) — C(server):
  фейк виден B, не виден C; проверяются TTL, битая сумма, порядок.
- golden decisions + `pcapdiff`; unit на чексуммы (v4/v6, TCP/UDP), CH, reasm, plan-guard;
  fuzz на все парсеры; soak (RSS/FD стабильны, drops=0); bench (регрессия >10% = fail).
- `scripts/check.sh` (≤60 c) после каждого шага: build -Werror, fmt, sizecheck, layering, unit.
  Pre-commit через `hooks-install.sh`. Полный `ci.sh` + `Dockerfile.arch` для воспроизводимости.

---

## 15. Дорожная карта

| Фаза | Содержание | Критерий |
|---|---|---|
| 0 | скелет, CMake, bootstrap-логи, CLI-диспетчер, cfg_v1 frozen, `--dry-run/--version`, check.sh | `check.sh` зелёный |
| 1 | nft-менеджер, очереди out/in pass-through, raw_emit, doctor/selftest, queue_stats, netns-гейт | трафик ходит; kill -9 сеть не ломает |
| 2 | packets + rewrite/checksums + golden; проверка GSO/CSUMNOTREADY на стенде | мутации валидны на pcap |
| 3 | l7 TLS + reasm + flow-трекер + HOLD/replay | CH из 3 сегментов собирается и десинкается |
| 4 | split + fake + guard + shield + leak-детектор + autottl | `fake-not-delivered` зелёный |
| 5 | engine: match/strategy/fallback/backoff, seq-range ретрансмиты; capture/blackbox/dump/explain | реальный сайт открывается по профилю |
| 6 | IPv6-фрагментация, `ipid`/`hopbyhop`, ответный фильтр, ECH/no-SNI fallback, `probe`, техники `ttl`/`dup`/`seqovl`/`oob`/`tlsrec`, fake-опции + `ts`/`datanoack`/`badack`; осталось `wssize`/`mss` | объяснимо, что не так и почему |
| 7 | QUIC (крипто, fake Initial, `quic_block`), IPv6-специфика | QUIC-стратегии в профиле |
| 8 | автоподбор, autohostlist, полировка systemd/доков | работает без ручного тюнинга |

---

## 16. Открытые вопросы

Нет блокирующих: язык — C++23 (ADR-1), скоуп — локальная машина, только systemd,
fail-open по умолчанию. Всё остальное фиксируется ADR по мере необходимости.
