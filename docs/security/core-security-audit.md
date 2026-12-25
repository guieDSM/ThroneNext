# Formal Security Audit — ThroneNext Rust Core (`rust-core/`)

**Дата аудита:** 2026-12-25  
**Область охвата:** Все 12 крейтов workspace `rust-core/` (`throne-vault`, `throne-model`, `throne-ipc`, `throne-routing`, `throne-config`, `throne-subscription`, `throne-net`, `throne-storage`, `throne-sys`, `throne-engine`, `throne-core`, `throne-mcp`).  
**Методология:** Полный статический анализ исходного кода (line-by-line review всех `.rs` и `.sql` файлов), анализ границ доверия и модели угроз, ручной аудит всех `unsafe`-блоков и FFI-вызовов Win32/libc, проверка криптографических примитивов, валидаторов, парсеров и регрессионное тестирование (`cargo clippy -D warnings`, `cargo test --locked`).

---

## 1. Модель угроз и границы доверия

### 1.1 Границы доверия (Trust Boundaries)

```mermaid
flowchart LR
    subgraph Untrusted["Недоверенные внешние источники"]
        Sub["Удалённые подписки / маршруты (HTTPS)"]
        Links["Share-ссылки / YAML / JSON / INI"]
        Ext["Chrome Capture Extension (127.0.0.1:18472)"]
        Legacy["Legacy SQLite БД (migrate)"]
    end

    subgraph TrustedUI["Доверенный локальный UI (тот же пользователь)"]
        UI["rust-ui (throne-ipc::Client)"]
    end

    subgraph Core["throne-core (единоличный владелец состояния)"]
        IPC["IPC v1 (анонимные pipes stdin/stdout)"]
        Val["Парсеры / Валидаторы (strict_json, allowlists)"]
        Vault["throne-vault (XChaCha20-Poly1305) + DPAPI"]
        DB["SQLite (core-v1/core.db)"]
        Sys["throne-sys (WinINet / DNS / Job Objects / ACL)"]
    end

    subgraph Child["Дочерние движки (доверенные бинарники пакета)"]
        SB["sing-box (конфиг через stdin, без диска)"]
        XR["xray (конфиг через stdin, без диска)"]
    end

    Sub --> Val
    Links --> Val
    Ext --> Val
    Legacy --> Val
    UI <-->|Framed JSON <=16 MiB| IPC
    IPC --> Val
    Val --> Vault --> DB
    Core -->|stdin pipe + Job Object| SB
    Core -->|stdin pipe + Job Object| XR
    Core --> Sys
```

### 1.2 Цели безопасности
1. **Изоляция секретов:** учётные данные прокси, приватные ключи WireGuard/SSH, секреты OTP, URL подписок с токенами, HWID и Bearer-токены Clash API не должны утекать в логи, `Debug`-вывод, stderr, открытые столбцы БД или файлы временных конфигов.
2. **Fail-closed при разборе недоверенных данных:** подписки, share-ссылки, Clash YAML, маршруты, SRS-правила и legacy БД проходят строгие белые списки полей, лимиты глубины/узлов/размера и отклоняют любые опасные опции (произвольные пути к файлам, запуск команд, `allowInsecure`, приватные адреса в удалённых подписках).
3. **Защита от SSRF и DNS rebinding:** все удалённые HTTPS-запросы проверяют `public_ip` на уровне собственного `Resolver` (`InternetOnly`) непосредственно перед открытием TCP-соединения и запрещают междоменные редиректы.
4. **Безопасное управление процессами и ОС:** движки запускаются с очищенным окружением, фиксированными аргументами, привязкой к Windows Job Object (`KILL_ON_JOB_CLOSE`) / Linux `PR_SET_PDEATHSIG`, конфигурация передаётся строго по `stdin`, а системные прокси/DNS фиксируются в зашифрованном журнале до изменения и восстанавливаются наблюдателем (`watch`) при аварии.
5. **Минимизация `unsafe`:** 11 из 12 крейтов компилируются с `#![forbid(unsafe_code)]`; весь FFI сосредоточен в `throne-sys` с workspace-линтами `unsafe_op_in_unsafe_fn = "deny"` и `undocumented_unsafe_blocks = "deny"`.

### 1.3 Вне модели угроз (Out of Scope)
- Вредоносный код, уже выполняющийся от имени того же пользователя Windows/Unix с правом чтения памяти процесса, доступа к пользовательскому DPAPI или перехвата дескрипторов IPC.
- Компрометация самих исполняемых файлов `sing-box` / `xray` в установочном каталоге `engines/` (защищается правами установщика и ОС).

---

## 2. Сводка находок по уровню критичности

| Severity | Всего найдено | Исправлено в коде | Осознанный риск / ограничение |
|---|---:|---:|---:|
| **Critical** | 0 | 0 | 0 |
| **High** | 2 | 2 | 0 |
| **Medium** | 5 | 5 | 0 |
| **Low** | 3 | 3 | 0 |
| **Info / Accepted Risk** | 1 | — | 1 |
| **Итого** | **11** | **10** | **1** |

---

## 3. Подробный перечень находок и исправлений

### SEC-01 [High] — Проверка прав доступа на секретные файлы Unix допускала `0644` (world-readable)
- **Статус:** Исправлено
- **Файлы:** `rust-core/crates/throne-sys/src/unix.rs`, `rust-core/crates/throne-sys/src/files.rs`
- **Описание:** Функция `check_private(path, false)` на Unix проверяла `meta.mode() & 0o022 != 0` (только биты записи для группы/остальных), не проверяя биты чтения и исполнения (`0o055`). Если `storage.key` (где на Unix хранится сырой 32-байтовый ключ хранилища), `network.journal` или `.throne-session` получали права `0644`, проверка проходила успешно.
- **Исправление:** Добавлена функция `os::check_open_file(&file, strict)` с проверкой по открытому файловому дескриптору (`fstat`). Для всех операций `create_file` и `read_file` в `throne-sys/src/files.rs` применяется `strict = true` (`meta.mode() & 0o077 == 0`, то есть строго `0600` и ниже для владельца).

### SEC-02 [High] — TOCTOU и следование по симлинкам в `read_file` и `windows::private::check_private`
- **Статус:** Исправлено
- **Файлы:** `rust-core/crates/throne-sys/src/files.rs`, `rust-core/crates/throne-sys/src/windows/private.rs`, `rust-core/crates/throne-sys/src/windows/mod.rs`
- **Описание:** `read_file()` последовательно вызывала `regular(path)`, `os::check_private(path, false)` и повторный `File::open(path)` без `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`. В `windows/private.rs` `check_private()` также открывала файл без `FILE_FLAG_OPEN_REPARSE_POINT` и вызывала `GetNamedSecurityInfoW(path)` по имени пути, а не по дескриптору.
- **Исправление:**
  - `read_file()` теперь открывает файл один раз с `O_NOFOLLOW` (Unix) / `FILE_FLAG_OPEN_REPARSE_POINT` (Windows), проверяет атрибуты (`nNumberOfLinks == 1`, отсутствие `FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY`) и DACL непосредственно по открытому `HANDLE` через `GetSecurityInfo(file.as_raw_handle(), ...)` (Windows) / `file.metadata()` (Unix), после чего читает данные из **того же самого** дескриптора.
  - `create_file()` и `windows::private::check_private(path, false)` переведены на `check_open_file()`.

### SEC-03 [Medium] — Неполный список локальных/специальных TLD в `check_remote()` удалённых подписок
- **Статус:** Исправлено
- **Файлы:** `rust-core/crates/throne-subscription/src/lib.rs`
- **Описание:** Фильтр удалённых подписок `check_remote()` блокировал `.localhost`, `.local`, `.internal`, `.home.arpa`, но пропускал `.onion` (в отличие от `throne_model::remote_url`, который блокирует `.onion`).
- **Исправление:** Добавлен суффикс `.onion` в список запрещённых доменов `check_remote()`.
- **Регрессионный тест:** `throne-subscription/tests/formats.rs::real_world_reality_ws_early_data_hy2_pin_and_clash_smux`.

### SEC-04 [Medium] — Обход флага `prevent_modifications` заблокированных raw-маршрутов через `apply_exceptions`
- **Статус:** Исправлено
- **Файлы:** `rust-core/crates/throne-routing/src/simple.rs`
- **Описание:** `apply_exceptions()` не проверяла `route.prevent_modifications`, вследствие чего IPC-команда `exceptions` могла внедрять новые правила `direct` в заблокированный raw-маршрут.
- **Исправление:** В начале `apply_exceptions()` добавлена проверка `if route.prevent_modifications { return Err(Error::Conflict); }`.
- **Регрессионный тест:** `throne-routing/tests/policy.rs::locked_raw_route_rejects_exceptions_and_geosite_projects_to_dns`.

### SEC-05 [Medium] — Неочищенные heap-копии секретов при измерении размера JSON и экспорте подписок
- **Статус:** Исправлено
- **Файлы:** `rust-core/crates/throne-model/src/input.rs`, `rust-core/crates/throne-config/src/{validate,build}.rs`, `rust-core/crates/throne-storage/src/catalog.rs`, `rust-core/crates/throne-core/src/commands.rs`, `rust-core/crates/throne-subscription/src/lib.rs`
- **Описание:** В 6 точках кода (`validate::normalize`, `build::compile`, `build::Builder::load`, `catalog::copy_profiles`, `catalog::import`, `commands::export_profiles`) для проверки лимита размера выполнялась сериализация профилей/конфигов с паролями, ключами и bearer-токенами в временный `Vec<u8>` без `Zeroizing`. В `throne-subscription::export` промежуточный plaintext `String` при `base64 == true` также освобождался без затирания.
- **Исправление:**
  - В `throne-model` добавлена функция `json_size(&T)` на базе `CountingWriter` (подсчёт длины без выделения памяти и без копирования секретов в кучу), заменившая все 6 вызовов `serde_json::to_vec(...).len()`.
  - В `throne-subscription::export` буфер обёрнут в `Secret` (автоматический `zeroize` в `Drop`).
- **Регрессионный тест:** `throne-model/src/input.rs::tests::quota_handles_empty_expire_and_json_size_matches_vec`.

### SEC-06 [Medium] — Потенциальное бесконечное зависание `Watch::disarm()` при остановке/выключении демона
- **Статус:** Исправлено
- **Файлы:** `rust-core/crates/throne-core/src/watch.rs`
- **Описание:** `Watch::disarm()` выполняла безусловный блокирующий `self.0.wait()` без таймаута. Если дочерний процесс-наблюдатель был приостановлен или завис, вызов `stop()`/`shutdown()` блокировал весь однопоточный event loop демона.
- **Исправление:** Ожидание ограничено таймаутом 2 секунды (`try_wait()`), после чего выполняется принудительное завершение (`kill()` + `wait()`).

### SEC-07 [Medium] — Окно подмены симлинка в `throne-storage/src/snapshot.rs::fingerprint()`
- **Статус:** Исправлено
- **Файлы:** `rust-core/crates/throne-storage/src/snapshot.rs`
- **Описание:** `fingerprint()` проверяла `symlink_metadata()` перед `OpenOptions::open(path)`, но не использовала `FILE_FLAG_OPEN_REPARSE_POINT` на Windows и не сверяла метаданные открытого дескриптора `(dev, ino)` / `FILE_ATTRIBUTE_REPARSE_POINT` после открытия.
- **Исправление:** Добавлен флаг `FILE_FLAG_OPEN_REPARSE_POINT` (`0x0020_0000`) на Windows, проверка `file_attributes() & 0x0400 == 0` и сверка `(dev, ino)` на Unix + проверка длины файла по открытому дескриптору до хеширования SHA-256.

### SEC-08 [Low] — Пропуск зарезервированного имени устройства `CLOCK$` и неполная валидация путей в `throne-ipc::Client`
- **Статус:** Исправлено
- **Файлы:** `rust-core/crates/throne-sys/src/files.rs`, `rust-core/crates/throne-ipc/src/client.rs`
- **Описание:** `throne-sys/src/files.rs::parts()` не включала Windows-устройство `CLOCK$`. В `throne-ipc/src/client.rs` функция `check_absolute()` не отклоняла `Component::CurDir`, двоеточия (NTFS ADS), завершающие точки/пробелы и имена устройств Windows, а проверка `executable` не проверяла бит `FILE_ATTRIBUTE_REPARSE_POINT` на Windows.
- **Исправление:** Добавлен `CLOCK$` в `files.rs`, синхронизированы проверки пути и reparse-point в `client.rs`.
- **Регрессионный тест:** `throne-sys/src/files.rs::tests::unsafe_paths_are_rejected`.

### SEC-09 [Low] — Повторная команда `Hello` принималась сервером после завершённого handshake
- **Статус:** Исправлено
- **Файлы:** `rust-core/crates/throne-ipc/src/lib.rs`
- **Описание:** `Client::send` запрещал повторный `Hello`, но серверный `Session::accept` допускал повторный `Command::Hello {}` при `self.last > 0`.
- **Исправление:** В `Session::accept` добавлена проверка `if self.last != 0 && matches!(request.command, Command::Hello {}) { return Err(Error::Conflict); }`.
- **Регрессионный тест:** `throne-ipc/src/lib.rs::tests::greeting_and_replay`.

### SEC-10 [Low] — Проверка `INHERIT_ONLY_ACE` при валидации DACL в `windows/private.rs`
- **Статус:** Исправлено
- **Файлы:** `rust-core/crates/throne-sys/src/windows/private.rs`
- **Описание:** При проверке DACL ACE с флагом `INHERIT_ONLY_ACE` для текущего пользователя засчитывался в `self_allowed`, хотя такой ACE не даёт эффективного доступа к самому объекту.
- **Исправление:** `self_allowed = true` устанавливается только если `u32::from((*header).AceFlags) & INHERIT_ONLY_ACE == 0`.

### SEC-11 [Informational / Accepted Risk] — Осознанные ограничения архитектуры
1. **`serde_json::Value` в памяти:** промежуточные DOM-деревья профилей и конфигов (`serde_json::Value`) не затираются через `zeroize` при освобождении (ограничение стандартной библиотеки `serde_json`). При этом ключевой материал `Vault`, raw-кадры IPC (`Zeroizing<Vec<u8>>`), `Secret`, буферы `send_config`, OTP-ключи/дайджесты и DPAPI-выход очищаются через `zeroize`.
2. **Хранение ключа на Unix:** на Windows ключ защищён DPAPI текущего пользователя (`CRYPTPROTECT_UI_FORBIDDEN`); на Unix отсутствует интеграция с Secret Service/Keychain, защита опирается на приватный каталог `0700` и файл `storage.key` строго `0600` (подтверждено в SEC-01).
3. **Отсутствие жёсткого SHA-256 pinning бинарников `engines/`:** `sing-box` и `xray` валидируются как обычные файлы без симлинков внутри доверенного каталога `--engine-dir`, но их хеши не зашиты в код для совместимости с обновляемыми сборками движков. Целостность каталога `engines/` обеспечивается установщиком и правами ОС.

---

## 4. Аудит по подсистемам (проверенные контроли)

| Крейт | Проверенные механизмы безопасности | Вердикт |
|---|---|---|
| `throne-vault` | `#![forbid(unsafe_code)]`; XChaCha20-Poly1305 (24-байтовый случайный nonce из `getrandom`, 16-байтовый тег); AAD `throne/1/{scope}/{id}` предотвращает подмену записей между таблицами/ID; `Zeroizing<[u8; 32]>` для ключа и открытого JSON; отсутствие `Debug`. | **Проверено, без уязвимостей** |
| `throne-model` | `#![forbid(unsafe_code)]`; `Secret` с `[redacted]` `Debug` и `Zeroize` в `Drop`; `Profile` скрывает `settings` и `name` в `Debug`; `strict_json` ограничивает глубину (32), узлы (250 000), длину ключей (1024), дубликаты ключей и хвост; `public_ip` фильтрует все RFC1918/CGNAT/loopback/link-local/multicast/doc/ULA/6to4/IPv4-mapped IPv6; `json_size` без аллокаций. | **Проверено, усилено (SEC-05)** |
| `throne-ipc` | `#![forbid(unsafe_code)]`; строгий `#[serde(deny_unknown_fields)]` на всех DTO; длина кадра `1..=16 MiB`; строго монотонный `id`; запрет повторного `Hello` (SEC-09); `Client::connect` проверяет абсолютный путь, отсутствие reparse point (SEC-08), `CREATE_NO_WINDOW`; очередь ограничена `MAX_OUTSTANDING = 4`. | **Проверено, усилено (SEC-08, SEC-09)** |
| `throne-subscription` | `#![forbid(unsafe_code)]`; однократная распаковка base64; saphyr-parser для Clash YAML запрещает теги, алиасы, якоря, `<<`, мультидокументы, глубокую вложенность и дубликаты ключей; `parse_remote` отклоняет локальные/приватные/онлайн-зарезервированные адреса (включая `.onion`, SEC-03), `bind_interface`, `Direct`/`Chain`/`Tailscale`/`SingConfig`/`XrayConfig`; отбраковка `insecure`/`allowInsecure`/`*_path`/`PreUp`/`PostUp`. | **Проверено, усилено (SEC-03, SEC-05)** |
| `throne-net` | `#![forbid(unsafe_code)]`; `InternetOnly` resolver проверяет `public_ip` для **всех** резолвленных IP до подключения (защита от DNS rebinding и SSRF); `https_only(true)`, `max_redirects(0)` в ureq + ручной цикл ≤ 3 same-origin редиректов; запрет сжатия (`Accept-Encoding: identity`, защита от zip-bomb); `capture::Bridge` слушает только `127.0.0.1:18472`, требует `Host`, `X-Throne-Capture: 1`, `Origin: chrome-extension://<32 a-p>` (на OPTIONS и при наличии на POST), запрещает `Transfer-Encoding` и дубликаты заголовков, лимит тела 64 KiB, TTL 300 с. | **Проверено, без уязвимостей** |
| `throne-config` & `throne-routing` | `#![forbid(unsafe_code)]`; жёсткие белые списки полей для каждого протокола sing-box и Xray; запрет `insecure`, `certificate_path`, `private_key_path`, `ext:`/`ext-`, `downloadSettings`, `extra_core_path`; лимиты на размер/сложность regex (`size_limit=128 KiB`, `nest_limit=32`, ReDoS-safe Rust `regex` engine); `apply_exceptions` уважает `prevent_modifications` (SEC-04); локальные мосты sing-box↔Xray аутентифицированы 256-битными случайными секретами. | **Проверено, усилено (SEC-04, SEC-05)** |
| `throne-engine` | `#![forbid(unsafe_code)]`; запуск только `sing-box`/`xray` из доверенного `--engine-dir` с фиксированными аргументами (`-c stdin` / `-c stdin:`), очищенным `env` и `ProcessGroup`; конфиг с секретами никогда не пишется на диск; проверка владения сокетами (`owns_listeners`) перед отправкой Bearer-токена и завершением старта; SRS rule-set проверяется по SHA-256, SRS-заголовку, ограниченной декомпрессии zlib (≤128 MiB) и изолированному `sing-box check` (Job memory limit 512 MiB, `GOMEMLIMIT=384MiB`). | **Проверено, без уязвимостей** |
| `throne-storage` | `#![forbid(unsafe_code)]`; `SQLITE_DBCONFIG_DEFENSIVE`, `TRUSTED_SCHEMA=false`, `ENABLE_VIEW=false`, `ENABLE_TRIGGER=false`, `ATTACHED=0`, лимиты SQLite; параметризованные запросы без SQL-инъекций; `migration::Source` проверяет `sqlite_schema` (отклоняет view/trigger/virtual table) и ограничивает время/строки через `progress_handler`; `snapshot` проверяет AEAD-запечатанный SHA-256 до открытия SQLite + lock `FILE_SHARE_READ` + reparse-check (SEC-07); HOTP защищён от отката счётчика. | **Проверено, усилено (SEC-05, SEC-07)** |
| `throne-sys` | Единственный крейт с `unsafe`; эксклюзивный `owner.lock`; защита от симлинков/junctions на каждом компоненте пути; Windows DACL строго `SYSTEM` + текущий пользователь (SEC-02, SEC-10); Unix `0700` каталог + `0600` секреты (SEC-01); DPAPI `CRYPTPROTECT_UI_FORBIDDEN` с `zeroize` буфера до `LocalFree`; транзакционный журнал прокси/DNS с проверкой вмешательства третьих сторон. | **Проверено, усилено (SEC-01, SEC-02, SEC-08, SEC-10)** |
| `throne-core` | `#![forbid(unsafe_code)]`; `panic::set_hook` скрывает детали паники (`internal`); `require_pipes()` запрещает консоль/файлы в `serve`/`watch`; `Watch` процесс восстанавливает сетевые настройки при жёстком падении демона и ограничен таймаутом в `disarm()` (SEC-06); обратное давление IPC с разрывом сеанса через 2 с переполнения. | **Проверено, усилено (SEC-05, SEC-06)** |

---

## 5. Полная инвентаризация `unsafe`-блоков

Во всём workspace `rust-core/` **10 из 11 крейтов** имеют `#![forbid(unsafe_code)]`. Все `unsafe`-блоки расположены исключительно в `throne-sys` и снабжены комментариями `// SAFETY:`.

| Файл | Строки | API / операция | Инвариант безопасности и вердикт |
|---|---|---|---|
| `throne-sys/src/process.rs` | 19 | `GetFileType(handle)` | Заимствованные стандартные дескрипторы процесса (`stdin`/`stdout`). **Безопасно.** |
| `throne-sys/src/process.rs` | 83 | `CommandExt::pre_exec` + `prctl(PR_SET_PDEATHSIG)` + `getppid` (Linux) | Async-signal-safe системные вызовы со скалярными аргументами, без аллокаций. **Безопасно.** |
| `throne-sys/src/sockets.rs` | 49 | `GetExtendedTcpTable` / `GetExtendedUdpTable` | Выровненный `Vec<u32>` буфер с точной длиной в байтах; индексация через `chunks_exact` и проверку границ `entries`. **Безопасно.** |
| `throne-sys/src/unix.rs` | 26, 39, 66 | `libc::geteuid()` | Нет указателей и предусловий. **Безопасно.** |
| `throne-sys/src/unix.rs` | 92 | `libc::if_nametoindex(name.as_ptr())` | Валидный NUL-терминированный `CString`. **Безопасно.** |
| `throne-sys/src/unix.rs` | 112 | `libc::getpgid(pid)` | Скалярный PID живого дочернего процесса. **Безопасно.** |
| `throne-sys/src/unix.rs` | 123 | `libc::getrusage(RUSAGE_SELF, ...)` | `MaybeUninit<rusage>`, `assume_init` вызывается только при возврате `0`. **Безопасно.** |
| `throne-sys/src/windows/mod.rs` | 56, 62 | `unsafe fn from_wide(*const u16)` | Ограниченное сканирование до 32 768 `u16` с проверкой null и NUL-терминатора. **Безопасно.** |
| `throne-sys/src/windows/mod.rs` | 76 | `OpenProcessToken` + `OwnedHandle::from_raw_handle` | Запрос `TOKEN_QUERY`, передача владения только при успехе. **Безопасно.** |
| `throne-sys/src/windows/mod.rs` | 89 | `GetTokenInformation(TokenElevation)` | Буфер и размер соответствуют `TOKEN_ELEVATION`. **Безопасно.** |
| `throne-sys/src/windows/mod.rs` | 115, 134 | `CreateMutexW`, `WaitForSingleObject`, `ReleaseMutex` | `!Send` guard (`PhantomData<Rc<()>>`) гарантирует освобождение мьютекса в том же потоке. **Безопасно.** |
| `throne-sys/src/windows/private.rs` | 13 | `LocalFree(self.0)` (RAII `Local`) | Вызывается один раз в `Drop` для буферов из `LocalAlloc`/API. **Безопасно.** |
| `throne-sys/src/windows/private.rs` | 24 | `GetTokenInformation(TokenUser)` | Двухфазный запрос размера (`len <= 4096`), выровненный `Vec<usize>`, SID не покидает коллбэк. **Безопасно.** |
| `throne-sys/src/windows/private.rs` | 49 | `ConvertSidToStringSidW` | Защита возвращённой строки через `Local` + `from_wide`. **Безопасно.** |
| `throne-sys/src/windows/private.rs` | 66 | `ConvertStringSecurityDescriptorToSecurityDescriptorW` + `CreateDirectoryW` | NUL-терминированные UTF-16 строки, `Local` освобождает SD. **Безопасно.** |
| `throne-sys/src/windows/private.rs` | 92, 95 | `unsafe fn verify_security` (`IsValidAcl`, `EqualSid`, `IsWellKnownSid`, `GetAce`, `IsValidSid`) | Проверка `IsValidAcl`, `AceType == 0`, длины `AceSize >= offset + 8 + 4*SubAuthorityCount`, `IsValidSid`, `INHERIT_ONLY_ACE == 0`. **Безопасно.** |
| `throne-sys/src/windows/private.rs` | 139 | `GetFileInformationByHandle` | Фиксированная структура `BY_HANDLE_FILE_INFORMATION` на открытом `File`. **Безопасно.** |
| `throne-sys/src/windows/private.rs` | 149 | `GetSecurityInfo(handle, ...)` | Запрос по открытому `HANDLE`, `Local` освобождает дескриптор. **Безопасно.** |
| `throne-sys/src/windows/private.rs` | 184 | `GetNamedSecurityInfoW(path, ...)` | Используется только для каталогов; NUL-терминированный путь, `Local` освобождает SD. **Безопасно.** |
| `throne-sys/src/windows/private.rs` | 213 | `MoveFileExW` | Атомарная замена внутри заблокированного каталога, NUL-терминированные пути. **Безопасно.** |
| `throne-sys/src/windows/private.rs` | 228 | `CryptProtectData` / `CryptUnprotectData` | `CRYPTPROTECT_UI_FORBIDDEN`, копирование в `Zeroizing<Vec<u8>>`, `bytes.zeroize()` до `LocalFree`. **Безопасно.** |
| `throne-sys/src/windows/job.rs` | 17, 37 | `CreateJobObjectW`, `SetInformationJobObject`, `AssignProcessToJobObject` | Владение через `OwnedHandle`, корректный `size_of`, заимствование handle дочернего процесса. **Безопасно.** |
| `throne-sys/src/windows/job.rs` | 57 | `K32GetProcessMemoryInfo`, `GetProcessTimes` | Псевдодескриптор текущего процесса, корректные структуры. **Безопасно.** |
| `throne-sys/src/windows/proxy.rs` | 18 | `RasEnumEntriesW` | Корректный `dwSize` каждого элемента, ограничение до 250 записей, проверка `count <= entries.len()`. **Безопасно.** |
| `throne-sys/src/windows/proxy.rs` | 82 | `InternetQueryOptionW` + `GlobalFree` | Освобождение всех 3 возвращённых `pszValue` через `GlobalFree` на всех путях. **Безопасно.** |
| `throne-sys/src/windows/proxy.rs` | 125, 137 | `InternetSetOptionW` | Все UTF-16 буферы живут до возврата функции. **Безопасно.** |
| `throne-sys/src/windows/dns.rs` | 16, 25 | `GetBestInterface`, `ConvertInterfaceIndexToLuid`, `ConvertInterfaceLuidToGuid` | Выходные структуры на стеке, чтение только при `ERROR_SUCCESS`. **Безопасно.** |
| `throne-sys/src/windows/dns.rs` | 40, 44, 51, 132 | `GetModuleHandleW("iphlpapi.dll")`, `GetProcAddress("SetInterfaceDnsSettings")`, `transmute`, вызов | Сигнатура строго соответствует Win32 SDK (`GUID, *const DNS_INTERFACE_SETTINGS -> u32`), `iphlpapi.dll` статически прилинкована. **Безопасно.** |
| `throne-sys/src/windows/dns.rs` | 76 | `RegGetValueW(RRF_RT_REG_SZ)` | Стек-буфер `[u16; 4096]`, гарантированная NUL-терминация Win32. **Безопасно.** |

---

## 6. Дополнения Волны 3A (Deep Hardening, 2026-12-25)

### SEC-12 [Medium] — Устранение отказа Windows `MAX_PATH` (>= 248/260 символов), обхода `.` в `Path::components()` и directory-TOCTOU
- **Статус:** Исправлено
- **Файлы:** `rust-core/crates/throne-model/src/input.rs`, `rust-core/crates/throne-sys/src/files.rs`, `rust-core/crates/throne-sys/src/windows/{mod,private}.rs`, `rust-core/crates/throne-storage/src/{lib,snapshot,migration}.rs`, `rust-core/crates/throne-engine/src/{assets,lib}.rs`, `rust-core/crates/throne-ipc/src/client.rs`
- **Описание:**
  1. На Windows передача `--data-dir` длиной ≥ 248–253 символа приводила к отказу `CreateDirectoryW`/`GetNamedSecurityInfoW`/`MoveFileExW`/`std::fs`/SQLite `win32` VFS и возврату ложного `"permission_denied"` из `StateDir::open`.
  2. `Path::components()` в Rust стандартно опускает внутренние сегменты `.` (например, `C:\foo\.\bar`), из-за чего прежняя проверка `Component::CurDir` пропускала внутренние точки.
  3. `windows::private::check_private(path, true)` использовала путевой `GetNamedSecurityInfoW(path)` вместо дескрипторного `GetSecurityInfo(handle)` (остаточное окно directory-TOCTOU).
- **Исправление:**
  - Введена единая чистая функция `throne_model::host_path(path)` (без `unsafe`), которая строго валидирует путь (отклоняет внешние `\\?\`, `\\.\`, UNC, `..`, сырые внутренние `.`, двоеточия/ADS, NUL, хвостовые пробелы/точки, зарезервированные имена устройств Windows, компоненты > 255 UTF-16 и пути > 32 000 UTF-16 с `LimitExceeded`) и **только после прохождения всех проверок** нормализует длинные пути Windows (≥ 180 UTF-16) к `\\?\<canonical>`.
  - `throne-storage` открывает длинные пути через встроенный SQLite VFS `"win32-longpath"`.
  - `windows::private::check_private(path, true)` переведена на `CreateFileW(..., READ_CONTROL, ..., FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)` + `GetFileInformationByHandle` + `GetSecurityInfo(handle, ...)`, полностью устраняя directory-TOCTOU и обеспечивая поддержку длинных путей.
- **Регрессионные тесты:** `throne-model::input::tests::host_path_validates_and_handles_long_windows_paths`, `throne-sys::files::tests::long_data_dir_full_lifecycle`, `throne-core/tests/daemon.rs::long_data_dir_cli_and_ipc_roundtrip`.

### SEC-13 [Low] — Углублённый аудит Windows WinINet Proxy / Multi-Interface DNS (`throne-sys`)
- **Статус:** Исправлено
- **Файлы:** `rust-core/crates/throne-sys/src/windows/{dns,proxy}.rs`
- **Описание:**
  1. `dns.rs` использовал IPv4-only `GetBestInterface(1.1.1.1)` и не проверял `IF_TYPE_SOFTWARE_LOOPBACK`, что могло пропустить отдельный IPv6-интерфейс (split Wi-Fi/Ethernet или IPv6-only сеть) либо ошибочно выбрать loopback.
  2. `dns.rs::nameservers()` не обрабатывал `ERROR_PATH_NOT_FOUND` (отсутствующий подраздел `Tcpip6\Parameters\Interfaces\{GUID}`), не расширял буфер при `ERROR_MORE_DATA` (до лимита 64 KiB) и искал NUL по всему массиву без ограничения возвращённым `bytes`.
  3. `dns.rs::write()` не проверял соответствие семейства IP-адресов (`ipv6`) перед вызовом `SetInterfaceDnsSettings`.
  4. `proxy.rs::read_proxy()` не проверял `query.dwOptionError == 0`.
- **Исправление:** Переведено на `GetBestInterfaceEx` (IPv4 + IPv6) с фильтрацией `IF_TYPE_SOFTWARE_LOOPBACK` по `NET_LUID_LH`, поддержкой нескольких дефолтных интерфейсов (дедуплицированный план), корректной обработкой `ERROR_PATH_NOT_FOUND`/`ERROR_MORE_DATA`/границ `bytes`, валидацией семейства IP в `dns::write` и проверкой `dwOptionError == 0` в `read_proxy`. Добавлены юнит-тесты корпоративных PAC/AutoDetect/manual/empty-bypass и multi-interface DNS сценариев.

### Adversarial Fuzz / Mutation Security Test Suite (Волна 3A)
Добавлены 4 детерминированных набора враждебных тестов, покрывающие все недоверенные границы входа:
- `throne-subscription/tests/adversarial_parsers.rs` — 660+ мутаций share-ссылок по 12 протоколам, матрица SSRF-байпасов (octal/hex/decimal/IPv4-mapped IPv6/CGNAT/IMDS/ULA/`.onion`/`.local`/`.localhost`/trailing-dot/punycode), Clash YAML-бомбы (`&a`/`*a`, `<<`, теги, глубина, дубликаты, `skip-cert-verify`, `external-ui`/`tproxy-port`), WireGuard INI shell-hooks, `strict_json` лимиты (глубина 33+, > 250 000 узлов, дубликаты, trailing, ключи > 1024, непарные суррогаты).
- `throne-storage/tests/adversarial_storage.rs` — побайтовые bit-flips и усечения AEAD proof, подмена AAD (`scope`/`at`/key), bit-flips/усечение/дописывание/sidecar WAL файла снапшота с проверкой сохранности `core.db`, враждебные legacy SQLite БД (VIEW/TRIGGER, отрицательные ID, циклические proxy-chains, SQL-инъекции, битый JSON, BLOB, > `MAX_DOCUMENT`), 200 мутаций protobuf `otpauth-migration://`.
- `throne-ipc/tests/adversarial_ipc.rs` — враждебный фрейминг (`0`, `MAX_FRAME + 1`, `u32::MAX`, обрывы, битый UTF-8/JSON, неизвестные поля/команды, 250 мутированных кадров), replay/дублирующий `Hello`/немонотонные ID и серия из 500 последовательных команд.
- `throne-config/tests/adversarial_config.rs` — ReDoS-паттерны в `domain_regex` (проверка линейного времени и лимитов), гигантские CIDR/правила/вложенность, циклические и вложенные proxy-chains/группы, инъекции `\r\n\0`/заголовков/опасных опций и защита зарезервированных тегов `direct`/`block`/`dns-out`/`proxy`.

---

## 7. Закрытие перекрёстного ревью (`XCORE-01..16`) и аудит `throne-mcp` (Волна 5A, 2026-12-25)

Все находки независимого перекрёстного ревью из `docs/security/cross-review-core.md` разобраны и закрыты:

| ID | Severity | Статус | Реализация и проверка |
|---|---|---|---|
| `XCORE-01` | Medium | **Исправлено** | `throne-model/src/input.rs`: `host_path` теперь идемпотентно принимает уже валидированные локальные `Prefix::VerbatimDisk` (`\\?\C:\...`), строго отклоняя `\\?\UNC\...`, `\\?\Volume{...}`, `\\.\...`, `/`, `.`, `..`, ADS, device names и пути > 32 000 UTF-16. Покрыто тестом `host_path(&host_path(long)?) == Ok(...)`. |
| `XCORE-02` | Medium | **Исправлено** | `throne-ipc/src/client.rs`: `Client::connect` передаёт нормализованные `native_exe = host_path(executable)?` и `native_dir = host_path(dir)?` в `Command::new` и аргументы `--data-dir`/`--engine-dir`. |
| `XCORE-03` | Medium | **Исправлено** | `throne-sys/src/unix.rs`: в `Lock::acquire` проверка по пути `check_private(&path, false)?` заменена на дескрипторную `check_open_file(&file, true)?` (маска `0o077`, закрыт TOCTOU). |
| `XCORE-04` | Low | **Исправлено** | `throne-model/src/input.rs`: на Windows в сегментах `host_path` отклоняются `<`, `>`, `"`, `|`, `?`, `*` и ASCII control chars `0x00..=0x1F`/`0x7F`; на всех ОС отклоняются управляющие байты. |
| `XCORE-05` | Low | **Исправлено** | `throne-core/src/lib.rs`, `server.rs`: `Service::pending` хранит `Event`, а `sequence` назначается в `server::send_event` строго при успешной постановке кадра в очередь (дроп `Event::Stats`/`Event::Log` при backpressure не создаёт пропусков `sequence`). Покрыто тестом `dropped_stats_and_log_never_create_sequence_gaps`. |
| `XCORE-06` | Low | **Исправлено** | `throne-sys/src/windows/dns.rs`: `nameservers()` читает `RRF_RT_REG_SZ \| RRF_RT_REG_MULTI_SZ` через `parse_registry_nameservers`, исключает `IF_TYPE_TUNNEL` вместе с `IF_TYPE_SOFTWARE_LOOPBACK`, и документирует поведение при активном стороннем VPN (`IF_TYPE_PROP_VIRTUAL`) и fail-closed отказ для zone-scoped IPv6 (`fe80::1%12`). |
| `XCORE-07` | Low | **Исправлено** | `throne-storage/src/snapshot.rs`: добавлен RAII-guard `SnapshotCleanup` в `Store::backup` и `Store::create_snapshot`, удаляющий недописанный `copy-{at}.db` и sidecar-файлы `-wal`/`-shm`/`-journal` при ошибке до публикации `.proof`. |
| `XCORE-08` | Low | **Исправлено** | `throne-ipc/src/lib.rs`: `read()` переведён с одномоментного `vec![0; size]` на инкрементальное чтение чанками (`take(size as u64)`, начальная ёмкость `size.min(4096)`, zeroized буфер 8 KiB), исключая пиковую аллокацию 16 MiB при оборванном кадре. |
| `XCORE-09` | Low | **Исправлено** | `throne-sys/src/windows/job.rs`, `process.rs`, `throne-engine/src/child.rs`: на Windows движки запускаются через `ProcessGroup::spawn` с `CREATE_NO_WINDOW \| CREATE_SUSPENDED`, прикрепляются к Job Object и только затем возобновляются через `ResumeThread` (с немедленным `kill` при сбое attach/resume). |
| `XCORE-10` | Info | **Исправлено** | `throne-sys/src/windows/private.rs`: `verify_security` проверяет `ACCESS_ALLOWED_ACE.Mask` на наличие реальных прав чтения/записи для файлов и каталогов (отклоняя пустую и read-only маску). |
| `XCORE-11` | Info | **Исправлено** | `throne-sys/src/files.rs`: проверка перед генерацией нового `storage.key` включает осиротевшие `core.db-wal`, `core.db-shm`, `core.db-journal`. |
| `XCORE-12` | Info | **Осознанная политика** | Строгий отказ по `FILE_ATTRIBUTE_REPARSE_POINT` на родительских каталогах сохранён для защиты от symlink/junction-подмены; рекомендация использовать локальный `--data-dir` задокументирована в `docs/mcp/README.md`. |
| `XCORE-13` | Info | **Осознанный риск** | Сохранена обратная совместимость существующих DPAPI-блобов `storage.key` и атомарного `MoveFileExW` внутри защищённого `owner.lock` каталога `core-v1`. |
| `XCORE-14` | Info | **Исправлено** | `throne-sys/src/windows/dns.rs`: добавлена compile-time проверка `const { assert!(size_of::<GUID>() == 16 && align_of::<GUID>() == 4); }`. |
| `XCORE-15` | Info | **Исправлено** | Расширены регрессионные тесты: `adversarial_storage.rs` (backup+restore на пути ≥ 260 символов), `adversarial_ipc.rs` + `client.rs` (`Client::connect` на UNC/relative, `MAX_OUTSTANDING`, не-монотонный `Event::sequence`, оборванный `MAX_FRAME`), `adversarial_parsers.rs` (overflow/отрицательные `subscription_quota`, YAML mapping alias bomb), `adversarial_config.rs` (regex и бюджет в `dns.answers`), `live_engines.rs` (реальный `sing-box.exe` на `--data-dir` ≥ 260 символов). |
| `XCORE-16` | Info | **Исправлено** | `throne-sys/src/files.rs`: сравнение маркера `.throne-session` в `reap_session` выполняется case-insensitive на Windows строго внутри `dirs[0]`. |

### Безопасность нового MCP-сервера (`throne-mcp`)
- Компилируется с `#![forbid(unsafe_code)]`, без новых внешних зависимостей, с ограниченным чтением JSON-RPC строк (`<= 1 MiB`) и `strict_json`.
- **Защита секретов:** `throne-mcp/src/redact.rs` гарантирует, что пароли, `uuid`, приватные ключи, `preshared_key`, токены подписок, HWID, OTP-секреты, Bearer-токены и `mixed_auth` никогда не покидают границу MCP (подтверждено интеграционным тестом с реальным `throne-core.exe` в `throne-mcp/tests/mcp_protocol.rs`).
- **Защита файловой системы тем:** ID кастомных тем строго валидируются (`^[a-z0-9][a-z0-9_-]{0,47}$`, запрещены `..`, разделители, Windows-устройства и перекрытие встроенных тем), размер ограничен `32 KiB`, чтение/запись запрещают symlink/reparse points и выполняются атомарно.
- **Разделение привилегий:** `--mode read-only` блокирует все мутации; `--mode themes` разрешает только темы и `ui.json`; `--mode full` открывает управление маршрутами/настройками/подключением.

---

## 8. Заключение

Ядро `rust-core/` спроектировано по принципу defense-in-depth и имеет высокий базовый уровень безопасности. В рамках формального аудита, харденинга Волны 3A и закрытия перекрёстного ревью Волны 5A устранены все выявленные дефекты (`SEC-01`–`SEC-10`, `SEC-12`, `SEC-13` и `XCORE-01`–`XCORE-16`), а новый MCP-сервер `throne-mcp` построен с `#![forbid(unsafe_code)]`, строгим redaction секретов и сквозными интеграционными тестами. Все изменения подтверждены `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, проверкой контракта IPC v1, `cargo test --locked --workspace`, `live_engines` и Linux cross-check.
