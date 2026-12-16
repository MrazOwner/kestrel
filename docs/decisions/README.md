# Architecture Decision Records (ADR)

ADR — короткая неизменяемая запись о значимом архитектурном решении: контекст,
само решение и его последствия. Она фиксирует почему сделано именно так,
чтобы спор не переизобретали через полгода. Общий архитектурный фон — в
[`docs/architecture.md`](../architecture.md).

## Когда нужен новый ADR

Изменение контракта = новый ADR. Контрактом считаются:

- язык и разрешённое подмножество возможностей (ADR-1);
- модель решения — `ACCEPT` / `DROP_AND_EMIT` / `HOLD` / `REPLAY` и состав
  `Decision` (ADR-2, ADR-4);
- точка перехвата — хук, очередь, порядок относительно NAT (ADR-3);
- схема конфига — `cfg_model`, `schema_version`; любая смена схемы (ADR-5);
- исполнение — чем и как отправляются пакеты: verdict-мутация, raw, mark,
  shield, обработка ошибок (ADR-2, ADR-6).

ADR не нужен на багфиксы, рефакторинг без смены контракта, новые значения уже
закрытых словарей (например новая техника в `do={...}`), тесты и документацию.
Сомневаешься — пиши ADR: лишняя запись дешевле потерянного решения.

## Нумерация и файлы

- Сквозная нумерация `ADR-1`, `ADR-2`, …; номер не переиспользуется и не меняется.
- Файл: `ADR-0001-<slug>.md` (например `ADR-0003-hook-postrouting.md`).
- Статусы: `proposed`, `accepted`, `superseded by ADR-N`, `rejected`.
- Принятый ADR не редактируется. Передумали — новый ADR со ссылкой
  `Supersedes: ADR-N`; старый получает статус `superseded by ADR-N`.
- Новая запись добавляется в таблицу ниже в том же изменении, что и смена
  контракта.

## Шаблон

```markdown
# ADR-N: <короткое название решения>

- Статус: proposed | accepted | superseded by ADR-M
- Дата: YYYY-MM-DD

## Context

Что вынудило принять решение: ограничения ядра, требования, альтернативы,
цена ошибки. Без воды, но так, чтобы спор был понятен без автора.

## Decision

Одно предложение-решение, затем детали: границы, инварианты, что именно
запрещено. Формулировка проверяемая: «делаем X, не делаем Y».

## Consequences

Что становится проще, что сложнее и дороже, какие инварианты и тесты это
закрепляют, какие компромиссы приняты осознанно.
```

## Принятые решения

| ADR | Решение | Статус |
|---|---|---|
| ADR-1 | C++23 restricted: разрешённое подмножество, без исключений и RTTI, `-fno-exceptions -fno-rtti`, горячий путь без аллокаций | accepted |
| ADR-2 | Исполнение DROP + RAW: оригинал дропается, замены/фейки/dup шлются raw-ом; вердикт пакет не мутирует | accepted |
| ADR-3 | Точка перехвата — postrouting после srcnat (плюс input raw для входящих), а не output mangle | accepted |
| ADR-4 | HOLD/replay и состояние по диапазонам seq (`applied_ranges`, `max_seq_sent`) вместо «Done» после первого пакета | accepted |
| ADR-5 | Заморозка контракта `cfg_v1`: `schema_version` обязателен, изменения только аддитивные, смена схемы — новый ADR | accepted |
| ADR-6 | Без `--daemon`: только systemd + foreground (`Type=notify`, watchdog) | accepted |
| ADR-7 | Конфиг v2: `[lists]` + `[strategy.<name>]` + pipeline-DSL `do`; v1 отклоняется с миграционной ошибкой | accepted |
| ADR-8 | QUIC в v1.0 — MVP: block/UDP-ipfrag/tamper без расшифровки Initial; crypto-QUIC (HKDF/AES-GCM, fake Initial) — v1.1 | accepted |

## ADR-7. Конфиг v2: списки, именованные стратегии и pipeline-DSL

Контекст. Контракт cfg_v1 (ADR-5) вырос из CLI-эпохи: `[[strategy]]` с вложенными
`steps = [{...}]` многословен, не умеет именованные списки доменов/сетей и файлы
списков, а каждая техника требует нового набора ключей. Для реальных профилей нужны
списки сайтов, сети для ECH, компактное описание пайплайна и человеческие ошибки.

Решение. `schema_version = 2`. Конфиг TOML:

- `[lists]`: `youtube = ["youtube.com", ...]`, `youtube_nets = ["142.250.0.0/15", ...]`,
  `general = { file = "/path/list.txt" }`. Файлы читаются на этапе загрузки конфига
  (не на горячем пути), относительные пути — от директории конфига; лимиты: 8 МиБ,
  200k строк, строка 1 КиБ. `#`-комментарии и пустые строки игнорируются.
- `[strategy.<name>]`: `lists`, `hosts` (обратная совместимость), `dports`, `l7`,
  `do = "split(at=sni) -> fake(ttl=4, fool=ttl+badsum)"`. Шаги без `do` запрещены.
- Матчинг компилируется в `CompiledConfig`: домены — отсортированные lowercase-строки,
  parent-domain через суффиксный бинарный поиск; сети — сгруппированы по префиксу,
  адрес маскируется и ищется бинарно. Ноль аллокаций на пакет.
- Приоритет: при известном SNI матчатся доменные списки; IP/CIDR-списки решают только
  когда host пуст (ECH/нет SNI). Порядок кандидатов — порядок объявления.
- CLI: `--config PATH` (или `KESTREL_CONFIG`), `--do "..."`/`-s "..."` — собрать одну
  стратегию из DSL без файла; `--config` и `--do` взаимоисключающие.
- Ошибки парсера/DSL — `file:line:col: message`, exit 1; DSL сообщает смещение
  внутри строки `do`.
- v1-конфиги не поддерживаются: ошибка «unsupported schema_version 1 (expected 2;
  v1 configs must be migrated, see ADR-5)».

Следствия. Меняется контракт (ломающее изменение, обосновано ADR); `config
check|print|default` печатают v2 и `dump_text` обратим парсером
(`load(print(load(x))) == load(x)`); golden-фикстуры — `tests/fixtures/config/`;
`fakeopt:source=real-ch`, `sni`, `dupsid` реализованы в фазе 6d: fake собирается
из реального ClientHello с рандомизацией ClientRandom/SessionID и подменой SNI
(`l7/l7_tls_build.cc`); при отсутствии SNI-расширения фейк не строится.
`reload` по SIGHUP перечитывает конфиг и список-файлы (реализуется вместе с ctl
в следующем шаге).

## ADR-8. QUIC: MVP в v1.0 без расшифровки Initial

Контекст. QUIC = UDP/443, Initial шифрован (RFC 9001): чтобы прочитать SNI, нужны
Initial-секреты (HKDF-SHA256) и AES-128-GCM, плюс сборка валидного fake Initial.
Это большой крипто-блок (`crypto/`, `quic/`), а самый частый провайдерский сценарий —
«QUIC к нужным сервисам блокируется/душится целиком», который решается без расшифровки.

Решение. В v1.0 QUIC закрываем MVP:

- `l7 = "quic" | "udp"` — UDP-стратегии; матчинг по dports (числа и диапазоны
  `"50000-65535"`), IP/CIDR-спискам; домены для UDP не матчатся (SNI зашифрован).
- `quic-block` — терминальный шаг: дропаем UDP-датаграммы к матч-портам, клиент
  уходит на TCP, где работают TLS-профили.
- UDP-`ipfrag` — IP-фрагментация датаграммы (v4/v6), датаграмма восстанавливается
  сервером; DPI видит фрагменты.
- `tamper` — порча одного байта payload; сервер дропает (чексумма/парсер), клиент
  ретранслирует.

Не делаем в v1.0: расшифровку Initial, fake Initial, SNI-матчинг QUIC,
QUIC-специфичные split/disorder внутри потока. Это v1.1 (отдельный ADR).
Инвариант безопасности тот же: fake/порча никогда не должны приниматься сервером
как валидный QUIC (проверяется netns-стендом `quic`).

## ADR-9. On-path tlsrec is not supported

Status: superseded by ADR-10 (2026-12-16).

`tlsrec` splits one TLS handshake record into two valid records, which adds a
5-byte record header to the byte stream. On an on-path transparent intercept the
server's `rcv_nxt` shifts by +5 while the client keeps its own sequence numbers;
the next client segment overlaps the injected bytes and loses its first bytes,
so the connection breaks (verified against a real TLS stack and reproduced in
the lab). ByeDPI can afford `-r tlsrec` because it is a SOCKS proxy and rewrites
the whole stream as an endpoint.

Decision: kestrel parses `tlsrec` in configs for compatibility but refuses to
build a plan for it (`not usable on-path`), passing packets through untouched.
Anti-DPI record-level tricks must preserve the byte count (split/seqovl/fake).

Consequences: `dpi="reassembling"` no longer rewrites split into tlsrec; the
lab scenario and the netns assertion were updated to expect the refusal.

## ADR-10. On-path tlsrec with seq/ack translation (experimental)

Status: experimental (2026-12-16); supersedes ADR-9 for opt-in configs.

ADR-9 assumed that the +5-byte TLS record header cannot be reconciled with TCP.
The new implementation keeps per-flow translation state and rewrites the four
numbers that shift:

- client -> server: `seq += delta` for every segment after the rewritten
  ClientHello; retransmissions of the ClientHello replay the rewritten records;
- server -> client: `ack -= delta` for ACKs after the rewrite start; server
  sequence numbers are unchanged.

The executor gains an `NF_ACCEPT` verdict with replacement bytes. Inbound TCP
for tlsrec strategies is queued at prerouting raw (`in_pre`) so the translated
ACK is visible to conntrack and the client. Only flows that actually started
tlsrec are queued: the daemon adds the post-NAT client address/port to the
dynamic nftables set `tlsrec_flows4`/`tlsrec_flows6` (1h timeout) before emitting
the plan. `FlowState` stores `seq_delta`, `rewrite_start_seq` and
`seq_translate`; translated flows are exempt from normal idle eviction so a
long-lived connection keeps its offset (the flow table remains bounded by its
4096-entry capacity).

Decision: opt-in, experimental. Only a single `tlsrec(at=...)` step (optionally
preceded by `fake`) is supported. Not enabled in `all-best`; no auto candidate
uses it yet.

Known limitations (must be addressed before recommending it):
- NFQUEUE packet replacement is refused by the kernel outside the initial user
  namespace (`nfqnl_mangle` returns EPERM), so it does not work in rootless
  containers/user namespaces;
- server->client SACK block edges are translated together with ACK; client->server
  SACK blocks acknowledge unchanged server sequence numbers;
- the nftables set element has a 1h timeout; an idle tlsrec connection longer
  than that would lose inbound ACK translation (new elements are added only on
  the initial plan);
- translated flows are kept until flow-table pressure, not normal idle expiry;
- no lab scenario has been added yet; unit tests cover the plan and translation.
