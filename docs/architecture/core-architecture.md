# Архитектура ядра ThroneNext (`rust-core/`)

`rust-core/` — это автономный, однопользовательский демон `throne-core` (workspace из 11 крейтов на Rust 2024 edition), единолично владеющий зашифрованным хранилищем, конфигурацией движков, жизненным циклом дочерних процессов (`sing-box` и `xray`), телеметрией и системными сетевыми настройками ОС.

Контракт взаимодействия с UI описан в [core-ui-contract.md](../contracts/core-ui-contract.md), формат хранения и миграции — в [storage-and-migration.md](../contracts/storage-and-migration.md), формальный аудит безопасности — в [core-security-audit.md](../security/core-security-audit.md).

---

## 1. Карта крейтов и граф зависимостей

Все крейты, кроме `throne-sys`, компилируются с `#![forbid(unsafe_code)]`.

| Крейт | Назначение | `unsafe` |
|---|---|---|
| `throne-model` | Общие доменные типы (`Profile`, `Group`, `Route`, `Rule`, `Settings`, `Otp`, `Stats`, `Error`), константы лимитов, `Secret`, `strict_json`, `json_size`, валидация доменов/URL/`public_ip`. | Запрещён |
| `throne-vault` | Аутентифицированное шифрование записей (`XChaCha20-Poly1305` с 24-байтовым nonce и AAD `throne/1/{scope}/{id}`). | Запрещён |
| `throne-routing` | Нормализация маршрутов, компиляция правил sing-box, проекция DNS-правил, расчёт TUN-исключений, симулятор `explain`, простой ввод/исключения, обмен `throne-route-profile` v1. | Запрещён |
| `throne-config` | Семантическая валидация 20+ протоколов sing-box и Xray, построение детерминированного `Plan` (графы outbounds, цепочки, автоселектор, WARP, локальные SOCKS-мосты, DNS, TUN, NTP). | Запрещён |
| `throne-subscription` | Декодеры и экспортёры профилей/подписок: URI-схемы, v2rayN VMess, SIP002/008, ограниченный Clash YAML (`saphyr-parser`), WireGuard/AmneziaWG INI, JSON, deep-links, политика `parse_remote`. | Запрещён |
| `throne-net` | Сетевые клиенты с раздельными политиками: `remote` (HTTPS-only + `InternetOnly` anti-SSRF/DNS-rebinding resolver), loopback Clash API `Control`, прокси-диагностика (`tcp_latency`, `probe`), узкий Chrome Capture Bridge (`127.0.0.1:18472`). | Запрещён |
| `throne-sys` | Интеграция с ОС: приватный каталог `StateDir` (ACL/DPAPI/`0700`/`0600`/lock/сессии), транзакционный журнал прокси и DNS (`Network`), проверка владения сокетами (`owns_listeners`), Job Objects / `PR_SET_PDEATHSIG`, метрики процесса. | Изолированный FFI |
| `throne-storage` | SQLite v1 (`STRICT`, WAL, `DEFENSIVE`), каталог групп/профилей/маршрутов, OTP (TOTP/HOTP + Google Authenticator migration), история трафика и селекторов, read-only миграция из C++ ThroneNext, аутентифицированные бэкапы/восстановление. | Запрещён |
| `throne-engine` | Супервизия дочерних процессов `sing-box`/`xray` (конфиг через `stdin`, `ProcessGroup`, проверка готовности сокетов), контент-адресуемое хранилище SRS rule-set, изолированные `ProbePlan`, трекер соединений и телеметрии. | Запрещён |
| `throne-ipc` | Версионированный протокол IPC v1 (length-prefixed JSON), конечный автомат `Session`, клиентский SDK `Client` для `rust-ui`, генератор JSON Schema (`--features schema`). | Запрещён |
| `throne-core` | Бинарный и библиотечный координатор `Service`: однопоточный event loop, диспетчер команд IPC, пул фоновых заданий `Jobs`, планировщик автообновлений и свёртки трафика, процесс-наблюдатель `Watch`, CLI (`serve`, `migrate`, `backup`, `backups`, `restore`, `recover`, `watch`). | Запрещён |

```mermaid
flowchart TD
    model["throne-model"]
    vault["throne-vault"]
    routing["throne-routing"]
    config["throne-config"]
    sub["throne-subscription"]
    net["throne-net"]
    sys["throne-sys (unsafe FFI)"]
    storage["throne-storage"]
    engine["throne-engine"]
    ipc["throne-ipc"]
    core["throne-core (daemon + CLI)"]

    vault --> model
    routing --> model
    ipc --> model
    sys --> model
    sys --> vault
    config --> model
    config --> routing
    sub --> model
    sub --> config
    net --> model
    net --> routing
    storage --> model
    storage --> routing
    storage --> config
    storage --> vault
    engine --> model
    engine --> config
    engine --> net
    engine --> sys
    engine --> routing
    core --> model
    core --> routing
    core --> config
    core --> sub
    core --> net
    core --> storage
    core --> sys
    core --> engine
    core --> ipc
```

---

## 2. Основные потоки данных

### 2.1 Запуск демона и сеанс IPC v1
1. UI запускает `throne-core serve [--data-dir DIR] [--engine-dir DIR]` через `throne_ipc::Client::connect` с выделенными анонимными каналами `stdin`/`stdout` (на Windows с `CREATE_NO_WINDOW`).
2. `throne-core` проверяет `throne_sys::require_pipes()` (запрещает консоль и обычные файлы), открывает `StateDir` (проверка путей, ACL/прав, эксклюзивный `owner.lock`, загрузка/создание `storage.key`, очистка осиротевших `session-*`).
3. `Service::open` при наличии незакрытого `network.journal` сразу пытается выполнить `network.recover()`, открывает `core.db` и загружает `Settings`.
4. `server::serve` запускает два служебных потока ввода/вывода (`ui-input` и `ui-output`) с ограниченными каналами (`sync_channel(1)` на вход, `sync_channel(4)` на выход). Основной поток обрабатывает команды последовательно и периодически вызывает `Service::tick()`.
5. Кадры передаются в формате `u32 little-endian length + UTF-8 JSON` (`1..=16 MiB`). Первой командой обязана быть `hello` (`id >= 1`); все последующие запросы имеют строго возрастающие `id`, повторный `hello` отклоняется (`Conflict`). При переполнении выходной очереди события `Stats`/`Log` отбрасываются, а для остальных кадров через 2 с сеанс разрывается с откатом системных настроек.

### 2.2 Компиляция конфигурации и многодвижковые цепочки
```mermaid
sequenceDiagram
    participant UI
    participant Core as throne-core (Service)
    participant Config as throne-config
    participant Engine as throne-engine
    participant Sys as throne-sys

    UI->>Core: Start { profile_id, route_id, system_proxy, tun, system_dns }
    Core->>Config: compile(catalog, Reservations, settings, start, route)
    Config-->>Core: Plan { sing JSON, xray JSONs, ports, bearer, tags }
    Core->>Sys: network.plan(start, settings, mixed_port)
    Sys-->>Core: NetworkPlan (снимки LAN/RAS и DNS + Win32 Mutex)
    Core->>Engine: engines.start(Prepared)
    Engine->>Engine: resolve_assets (SHA-256 SRS) + isolate (Tailscale RunDir)
    Engine->>Engine: spawn Xray(s) -> Job Object -> stdin config -> owns_listeners()
    Engine->>Engine: spawn sing-box -> Job Object -> stdin config -> owns_listeners() + /version
    Engine-->>Core: Running
    Core->>Sys: Watch::arm() + network.apply(NetworkPlan)
    Sys->>Sys: Запись зашифрованного network.journal -> применение -> верификация
    Core-->>UI: Reply::Status + Event::State
```

- **Цепочки и мосты (`sing-box` ↔ `Xray`):** хопы цепочки (включая `group.front` и `group.landing`, а также обёртку `Settings.warp`) собираются в детерминированный граф. Независимые Xray-профили разделяют один дочерний процесс Xray, где каждый узел получает отдельный loopback-порт, уникальный 256-битный пароль и изолированное правило `inboundTag -> outboundTag`. Если за Xray-хопом следует sing-box-хоп, создаётся обратный аутентифицированный SOCKS-мост с `dialerProxy`.
- **DNS и FakeIP:** bootstrap-домены всех участвующих прокси-серверов резолвятся через `dns-direct`. При включённом `fake_ip` выставляется `independent_cache: true`, а `dns-direct` правила маршрутизации (домены, процессы, `geosite-*`) и `predefined` локальные ответы размещаются **перед** catch-all правилом FakeIP.
- **TUN-исключения:** `tun_exclusions` вычисляет безопасный список `route_exclude_address` (IPv4 + IPv6 при `tun.ipv6`), автоматически вычитая любые диапазоны, пересекающиеся с адресами самого TUN или не-direct правилами маршрутизации.

### 2.3 Супервизия движков и восстановление после сбоев
- **Владение процессами:** каждый запуск движка помещается в `ProcessGroup` (на Windows — `JobObject` с `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, а для валидации дополнительно лимит памяти 512 MiB; на Linux — `process_group(0)` и `PR_SET_PDEATHSIG(SIGKILL)`).
- **Отсутствие секретов на диске:** конфигурации `sing-box` и `xray` сериализуются в `Zeroizing<Vec<u8>>` и передаются исключительно по `stdin`.
- **Аутентификация локальных портов:** до передачи Bearer-секрета Clash API и до завершения старта `throne_sys::owns_listeners()` сверяет таблицу сокетов ОС (`GetExtendedTcpTable`/`GetExtendedUdpTable` на Windows, `/proc/<pid>/fd` + `/proc/<pid>/net/*` на Linux), гарантируя, что порт принадлежит именно нашему дочернему PID.
- **Crash recovery сетевых настроек:** перед первым изменением WinINet/DNS/GNOME демон запускает дочерний процесс `throne-core watch --data-dir DIR` и сохраняет запечатанный `network.journal` (по префиксу фактически применяемых записей). При нормальном `stop()`/`shutdown()` настройки откатываются (с сохранением чужих правок, если пользователь/администратор изменил их вручную), журнал удаляется, а наблюдателю отправляется сигнал `X` (с ограниченным ожиданием 2 с). При аварийном падении демона `stdin` наблюдателя получает EOF, и `watch` самостоятельно открывает `StateDir` и выполняет `Network::recover()`.

### 2.4 Телеметрия, планировщик и фоновые задания
- **Телеметрия (`Service::monitor`, 1 Гц):** проверяет живость `Watch` и дочерних движков, отслеживает смену системного интерфейса при `system_dns` (перезапуская сеанс), опрашивает `/connections` Clash API, дедуплицирует соединения, накапливает дельты по `Subject::Profile` и `Subject::App` в оперативных минутных корзинах, публикует `Event::Stats` (включая `core_memory_bytes` и `core_cpu_micros`).
- **Сброс и свёртка трафика (`Service::flush` / `maintain`):** запись в SQLite происходит на границе минуты, перед чтением истории и при остановке. Каждые 10 минут минутные корзины старше 48 часов сворачиваются в часовые (`seconds = 3600`), удаляются записи старше `retention_days` (по умолчанию 90 дней) и осиротевшая история удалённых автоселекторов.
- **Пул заданий (`Jobs`):** управляет максимум 3 параллельными загрузками (`refresh`, `refresh_route`, `install_rule_set`), одним пакетом тестов (`test`: TCP до 16 параллельно, прокси-тесты до 4 изолированных экземпляров) и одним `recheck` активного автоселектора. Воркеры не имеют доступа к `Store` и `Network`; они возвращают результат в основной поток, где проверяется отмена (`AtomicBool`) и защищённые профили (`protected()`), после чего применяется атомарная транзакция.
- **Автообновление:** каждые 30 с `Jobs::automatic` запрашивает `db.due_sources()` с учётом `refresh_minutes`, `route_refresh_minutes`, `archived`, `skip_auto_update`, активного маршрута и 5-минутного окна повтора при сбое.

---

## 3. Хранение данных, миграция и бэкапы

Все данные лежат в приватном подкаталоге `<data-dir>/core-v1/`:
- `owner.lock` — файловая блокировка единственного экземпляра.
- `storage.key` — 32-байтовый мастер-ключ (DPAPI на Windows, `0600` на Unix); никогда не пересоздаётся поверх существующей БД.
- `core.db` (+ `-wal`/`-shm`) — SQLite v1 (`application_id = 1414024782`, `user_version = 1`, `STRICT`, `WAL`, `synchronous = FULL`, `foreign_keys = ON`, `secure_delete = FAST`, `DEFENSIVE`). Индексные метаданные хранятся открыто для быстрой пагинации, все чувствительные тела записей (`groups.body`, `profiles.body`, `routes.body`, `otp.body`, `meta.payload`, `legacy.body`) зашифрованы через `throne-vault`.
- `network.journal` — зашифрованный журнал активных сетевых изменений ОС.
- `copy-{at}.db` + `copy-{at}.proof` — согласованные снимки SQLite (созданные через SQLite Backup API) и AEAD-запечатанные SHA-256 доказательства. При `restore` образ проверяется по `proof`, схеме и `quick_check(1)` до внесения изменений, предварительно создаётся undo-снимок, а для HOTP сохраняется максимальный счётчик.
- `rules/managed-{sha256}.srs` — контент-адресуемые пользовательские SRS rule-set.
- `session-{rand}/` — изолированные временные каталоги Tailscale с аутентифицированным маркером `.throne-session`.
- **Миграция (`throne-core migrate`):** выполняется в чистую БД в одной записывающей транзакции, открывая исходные `throne.db` и опциональную `throne_stats.db` строго в `READ_ONLY | NOFOLLOW` с проверкой `sqlite_schema` (без view/trigger/virtual table) и лимитом времени/строк. Нераспознанные или несовместимые записи сохраняются в зашифрованной таблице `legacy` (карантин) для ручного разбора через `legacy_items`/`read_legacy`.
