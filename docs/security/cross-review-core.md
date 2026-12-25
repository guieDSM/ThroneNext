# Независимое перекрёстное Adversarial-ревью ядра (Wave 4B)

Дата: 2026-12-25  
Объект ревью (read-only): изменения Волн 1A / 2A / 3A в `rust-core/`  
Проверенные файлы:
- `rust-core/crates/throne-model/src/input.rs`
- `rust-core/crates/throne-sys/src/files.rs`, `unix.rs`, `network.rs`, `sockets.rs`, `process.rs`
- `rust-core/crates/throne-sys/src/windows/{mod,private,dns,proxy,job}.rs`
- `rust-core/crates/throne-storage/src/{lib,snapshot,migration,catalog}.rs`
- `rust-core/crates/throne-ipc/src/{lib,client}.rs`
- `rust-core/crates/throne-engine/src/child.rs`
- `rust-core/crates/throne-core/src/{main,lib,server}.rs`
- `rust-core/crates/throne-subscription/tests/adversarial_parsers.rs`
- `rust-core/crates/throne-storage/tests/adversarial_storage.rs`
- `rust-core/crates/throne-ipc/tests/adversarial_ipc.rs`
- `rust-core/crates/throne-config/tests/adversarial_config.rs`
- `rust-core/crates/throne-core/tests/live_engines.rs`

## Сводка

| Severity | Количество |
| --- | ---: |
| Critical | 0 |
| High | 0 |
| Medium | 3 |
| Low | 6 |
| Info | 7 |
| **Всего** | **16** |

Общая оценка: кодовая база `rust-core/` спроектирована очень дисциплинированно.
Все `unsafe`-блоки локализованы в `throne-sys` (ядро, хранилище, IPC и CLI имеют
`#![forbid(unsafe_code)]`), DACL проверяется по уже открытому дескриптору
(без TOCTOU для файлов и каталогов), DPAPI-буфер затирается через `zeroize()`
до `LocalFree`, `GlobalAlloc`-строки WinINet освобождаются через `GlobalFree`
даже на ошибочных ветках, снапшоты защищены AEAD + SHA-256 и удерживают
`FILE_SHARE_READ` на время открытия SQLite, а HOTP-счётчики защищены от отката.
Критических и высоких уязвимостей не обнаружено; ниже перечислены реальные
дефекты корректности, edge cases Win32/Unix/IPC и пробелы покрытия для Волны 5.

---

## Medium

### XCORE-01 — `host_path` не идемпотентен и отвергает канонизированные `\\?\` пути на Windows
- **Severity:** Medium
- **Место:** `rust-core/crates/throne-model/src/input.rs:45-47`, `rust-core/crates/throne-model/src/input.rs:95-103`
- **Описание:** `host_path` принимает только `Prefix::Disk(drive)` и отвергает `Prefix::VerbatimDisk` (`\\?\C:\...`). При этом на Windows для путей длиной `>= 180` UTF-16 символов сам же `host_path` возвращает `\\?\C:\...`, а `std::fs::canonicalize()` и `tempfile::TempDir::path()` возвращают `\\?\C:\...` для длинных каталогов. В результате `host_path(&host_path(long)?)` всегда падает с `Error::InvalidInput`, и любой вызов `StateDir::open` / `Store::open` / `Client::connect` с канонизированным путём будет отклонён. В `files.rs:380` это обойдено вручную через извлечение `file_name()`.
- **Фикс для Волны 5:** либо добавить отдельную функцию `verbatim_path` / явно принимать уже валидированный `Prefix::VerbatimDisk(drive)` (только локальный ASCII-диск, с той же проверкой отсутствия `.`, `..`, ADS, device names и UNC `\\?\UNC\...`!), сохраняя отказ для `\\.\...` и `\\?\UNC\...`, либо чётко документировать и покрыть тестом единую границу нормализации.

### XCORE-02 — `throne-ipc::Client::connect` передаёт ненормализованный длинный путь в `Command::new`
- **Severity:** Medium
- **Место:** `rust-core/crates/throne-ipc/src/client.rs:104-109`
- **Описание:** `Client::connect` валидирует `executable`, `data_dir` и `engine_dir` через `check_absolute()` (`host_path`), но затем передаёт в `std::process::Command::new(executable)` и `.arg(dir)` исходные пути без `\\?\`-префикса. На Windows (при отключённом `LongPathsEnabled` или без `longPathAware` в манифесте) запуск `throne-core.exe`, расположенного по пути `>= 260` символов, завершится ошибкой запуска процесса, несмотря на успешную проверку `host_path`.
- **Фикс для Волны 5:** сохранять `let native_exe = host_path(executable)?;` и `let native_dir = host_path(dir)?;` и передавать `native_exe` / `native_dir` в `Command::new` и аргументы (предварительно убедившись, что CLI-парсер `throne-core` и дочерний `rust-core` корректно принимают `\\?\C:\...` после фикса XCORE-01).

### XCORE-03 — TOCTOU и ослабленная маска прав в `unix::Lock::acquire`
- **Severity:** Medium
- **Место:** `rust-core/crates/throne-sys/src/unix.rs:24`, `rust-core/crates/throne-sys/src/unix.rs:41`, `rust-core/crates/throne-sys/src/unix.rs:154-170`
- **Описание:** `Lock::acquire` открывает `.throne-system-proxy.lock` с `mode(0o600)` и `O_NOFOLLOW`, но затем проверяет права по пути (`check_private(&path, false)?`) вместо открытого дескриптора (`check_open_file(&file, true)?`). Кроме того, `check_private` проверяет маску `0o022`, допуская чтение группой/остальными (например, если файл существовал заранее с правами `0o644`), тогда как `check_open_file(&file, true)` требует строгую маску `0o077`.
- **Фикс для Волны 5:** заменить `check_private(&path, false)?;` в `unix.rs:170` на `check_open_file(&file, true)?;` (проверка владельца, `is_file()`, `nlink() == 1` и `mode & 0o077 == 0` прямо на открытом `File`).

---

## Low

### XCORE-04 — `host_path` не отфильтровывает недопустимые для Windows символы имён файлов и управляющие символы `0x01..=0x1F`
- **Severity:** Low
- **Место:** `rust-core/crates/throne-model/src/input.rs:67`
- **Описание:** Проверка `s.contains([':', '\0', '/', '\\'])` пропускает `<`, `>`, `"`, `|`, `?`, `*` и ASCII control chars `0x01..=0x1F` (например, `\r`, `\n`, `\t`), которые запрещены в именах файлов Win32 и могут искажать вывод/логи при диагностике.
- **Фикс для Волны 5:** расширить проверку на Windows до `s.chars().any(|ch| ch.is_ascii_control() || matches!(ch, ':' | '/' | '\\' | '<' | '>' | '"' | '|' | '?' | '*'))`.

### XCORE-05 — Сброс `Event::Stats` / `Event::Log` при backpressure создаёт ложные пропуски `sequence`
- **Severity:** Low
- **Место:** `rust-core/crates/throne-core/src/lib.rs:112-119`, `rust-core/crates/throne-core/src/server.rs:81`, `rust-core/crates/throne-core/src/server.rs:103-105`
- **Описание:** `Service::emit` назначает монотонный `self.seq` всем событиям до отправки в канал размером 4. При переполнении `server::send` молча отбрасывает `Event::Stats` и `Event::Log`. Клиент (`rust-ui/src/state.rs`) видит разрыв `sequence`, считает что потеряно важное событие и запускает лишнюю пересинхронизацию (`Status`, `Settings`, `refresh()`).
- **Фикс для Волны 5:** либо присваивать `sequence` в `ui-output` только для реально доставленных кадров (или разделить счётчик надёжных событий и дропаемых `Stats`/`Log`), либо ввести флаг `Event::Resync` при переполнении.

### XCORE-06 — Edge cases в `windows/dns.rs`: выбор активного VPN/TUN-адаптера, `REG_MULTI_SZ` и link-local IPv6 с zone ID
- **Severity:** Low
- **Место:** `rust-core/crates/throne-sys/src/windows/dns.rs:22-53`, `rust-core/crates/throne-sys/src/windows/dns.rs:144-156`, `rust-core/crates/throne-sys/src/windows/dns.rs:170`, `rust-core/crates/throne-sys/src/windows/dns.rs:238-261`
- **Описание:**
  1. `GetBestInterfaceEx(1.1.1.1)` возвращает интерфейс с лучшей метрикой, которым при уже запущенном стороннем VPN/TUN может оказаться виртуальный туннель (не loopback), что приведёт к записи `127.0.0.1` в DNS чужого туннеля вместо физического аплинка.
  2. `RegGetValueW` запрашивает строго `RRF_RT_REG_SZ`; если значение `NameServer` сохранено как `REG_MULTI_SZ`, снимок вернёт `FAIL`.
  3. Zone-scoped IPv6 DNS (`fe80::1%12`) корректно отклоняется как `Error::Unsupported` (fail-closed), однако на некоторых домашних/корпоративных IPv6-сетях это полностью блокирует включение системного DNS.
- **Фикс для Волны 5:** учитывать `IfType`/физический интерфейс при выборе цели DNS (или явно документировать ограничение при активном стороннем VPN), поддерживать чтение `RRF_RT_REG_SZ | RRF_RT_REG_MULTI_SZ` (для обратной совместимости с сохранением типа при восстановлении) и добавить отдельный код/подсказку для zone-scoped IPv6 DNS.

### XCORE-07 — Частично созданный `copy-{at}.db` остаётся на диске при сбое `Store::backup`
- **Severity:** Low
- **Место:** `rust-core/crates/throne-storage/src/snapshot.rs:127-160`
- **Описание:** Если `Backup::step`, `PRAGMA journal_mode=DELETE` или `sync_all()` падают после создания файла `copy-{at}.db` через `create_new(true)`, недописанный файл не удаляется. Файл `.proof` при этом не публикуется (целостность списка резервных копий не страдает), но повторная попытка создать копию с тем же timestamp `at` завершится `Error::Conflict`.
- **Фикс для Волны 5:** обернуть созданный `path` в RAII-guard, удаляющий `copy-{at}.db` (и возможные `-wal`/`-shm`/`-journal`) при возврате `Err`.

### XCORE-08 — Предварительная аллокация `vec![0; size]` в `throne_ipc::read` до получения тела кадра
- **Severity:** Low
- **Место:** `rust-core/crates/throne-ipc/src/lib.rs:456-460`
- **Описание:** После чтения 4-байтового заголовка `read()` сразу выделяет `Zeroizing::new(vec![0; size])` размером до `MAX_FRAME` (16 MiB), даже если собеседник сразу закроет поток или отправит 1 байт. Для приватного pipe с доверенным процессом риск невысокий, но при сбое заголовка возможен лишний пик аллокации.
- **Фикс для Волны 5:** читать тело кадра чанками (например, через `take(size as u64)` с постепенным ростом буфера или ограниченным `try_reserve`), плюс при желании использовать отдельный меньший лимит для клиентских команд без импорта.

### XCORE-09 — Окно между `spawn()` и `job.attach()` при запуске движков
- **Severity:** Low
- **Место:** `rust-core/crates/throne-engine/src/child.rs:42-53`
- **Описание:** Дочерний процесс `sing-box` / `xray` создаётся до прикрепления к Windows Job Object (`AssignProcessToJobObject`). Если `throne-core` будет принудительно убит именно в этом узком окне, дочерний процесс может остаться в системе (конфигурация и секреты в него ещё не переданы, поэтому утечки нет).
- **Фикс для Волны 5:** на Windows создавать процесс через `PROC_THREAD_ATTRIBUTE_JOB_LIST` (атомарная привязка к Job Object при `CreateProcessW`) либо с `CREATE_SUSPENDED` + `Attach` + `ResumeThread`.

---

## Info

### XCORE-10 — `verify_security` не проверяет `ACCESS_ALLOWED_ACE.Mask`
- **Severity:** Info
- **Место:** `rust-core/crates/throne-sys/src/windows/private.rs:114-129`
- **Описание:** Функция корректно валидирует владельца, `IsValidAcl`, `IsValidSid`, длину ACE (включая `SubAuthorityCount`), отклоняет любые `AceType != 0` и разрешает только SID текущего пользователя и `WinLocalSystemSid`. Однако поле `Mask` у ACE не проверяется: ACE с `Mask == 0` или read-only для пользователя засчитает `self_allowed = true`.
- **Фикс для Волны 5:** дополнительно проверять `(ace.Mask & REQUIRED_MASK) == REQUIRED_MASK` (например, `GENERIC_ALL` или `FILE_GENERIC_READ | FILE_GENERIC_WRITE` для файла / `FILE_LIST_DIRECTORY | FILE_ADD_FILE` для каталога).

### XCORE-11 — Проверка потери `storage.key` не учитывает осиротевшие SQLite sidecar-файлы
- **Severity:** Info
- **Место:** `rust-core/crates/throne-sys/src/files.rs:236-249`
- **Описание:** При отсутствии `storage.key` функция отказывается генерировать новый ключ, если есть `core.db`, `network.journal` или `copy-*`, но не проверяет наличие `core.db-wal` / `core.db-shm` / `core.db-journal` без основного `core.db`.
- **Фикс для Волны 5:** включить `["core.db-wal", "core.db-shm", "core.db-journal"]` в проверку перед генерацией нового `storage.key`.

### XCORE-12 — Проверка reparse point на всех родительских каталогах может блокировать OneDrive / junction-профили
- **Severity:** Info
- **Место:** `rust-core/crates/throne-sys/src/files.rs:54-72`
- **Описание:** Отказ по `FILE_ATTRIBUTE_REPARSE_POINT` на каждом предке пути намеренно защищает от symlink/junction-подмены. В корпоративных/облачных средах Windows (OneDrive Files On-Demand, перенаправление `%LOCALAPPDATA%` через junction) легитимные родительские каталоги могут иметь этот флаг.
- **Фикс для Волны 5:** оставить строгую политику по умолчанию, но выводить понятную диагностику/документацию с рекомендацией указать `--data-dir` на локальный неперенаправленный каталог.

### XCORE-13 — DPAPI без `pOptionalEntropy` и path-based `MoveFileExW` в `commit_file`
- **Severity:** Info
- **Место:** `rust-core/crates/throne-sys/src/windows/private.rs:233`, `rust-core/crates/throne-sys/src/windows/private.rs:259`
- **Описание:** `CryptProtectData` вызывается с `pOptionalEntropy = null()` (защита от других пользователей и профилей работает штатно; приложение-специфичная entropy дополнительно снижает риск путаницы блобов между приложениями одного пользователя). `commit_file` использует `MoveFileExW` по пути внутри уже заблокированного owner-only каталога; риск TOCTOU минимален благодаря DACL и `owner.lock`.
- **Фикс для Волны 5:** опционально рассмотреть `SetFileInformationByHandle(FileRenameInfo)` и версионированную entropy (с миграцией существующих `storage.key`).

### XCORE-14 — Ручной `transmute` для `SetInterfaceDnsSettings`
- **Severity:** Info
- **Место:** `rust-core/crates/throne-sys/src/windows/dns.rs:112-127`
- **Описание:** `SetInterfaceDnsSettings` резолвится через `GetModuleHandleW("iphlpapi.dll")` + `GetProcAddress` и приводится к `unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32`. В Win64 ABI (включая `x86_64-pc-windows-gnu`) 16-байтный `#[repr(C)] GUID` передаётся косвенно по указателю, что совпадает с MSVC. Тем не менее ручной `transmute` чувствителен к ошибкам сигнатуры.
- **Фикс для Волны 5:** добавить compile-time проверку `size_of::<GUID>() == 16` / `align_of::<GUID>() == 4` и, когда позволит минимальная поддерживаемая версия Windows (10 1903+), рассмотреть переход на типизированную обёртку из `windows-sys`.

### XCORE-15 — Пробелы покрытия в `adversarial_*.rs` и `live_engines.rs`
- **Severity:** Info
- **Место:** `adversarial_parsers.rs`, `adversarial_storage.rs`, `adversarial_ipc.rs`, `adversarial_config.rs`, `live_engines.rs`
- **Описание:**
  1. `adversarial_storage.rs` проверяет bit-flip/truncation/WAL smuggling и атаки на legacy SQLite, но не проверяет полный цикл **backup + restore на Windows-пути `>= 260` символов** через SQLite VFS `win32-longpath` (`rust-core/crates/throne-storage/src/lib.rs:83`).
  2. `live_engines.rs` не запускает реальные `sing-box.exe` / `xray.exe` с длинным `--data-dir` (`>= 260` символов) и не проверяет `mixed_auth` / IPv6 loopback.
  3. `adversarial_ipc.rs` не тестирует `Client::connect` (отказ на UNC/relative/reparse-путях), переполнение окна `MAX_OUTSTANDING = 4` и отказ на не-монотонном `Frame::Event::sequence`.
  4. `adversarial_parsers.rs` не тестирует overflow/отрицательные значения в `subscription_quota`, а также YAML anchor/alias-бомбу на отображениях (mapping merge/alias).
  5. `adversarial_config.rs` не проверяет regex в `dns.answers` и суммарный CPU-бюджет на `MAX_RULES * MAX_PATTERNS`.
- **Фикс для Волны 5:** дополнить перечисленные тестовые наборы соответствующими регрессионными сценариями.

### XCORE-16 — Регистрозависимое сравнение маркера `.throne-session` и молчаливый лимит `.take(2048)` в `reap_sessions`
- **Severity:** Info
- **Место:** `rust-core/crates/throne-sys/src/files.rs:304`, `rust-core/crates/throne-sys/src/files.rs:342`
- **Описание:** `if path == marker` сравнивает пути регистрозависимо (на Windows при наличии файла с другим регистром логика пропуска маркера не сработает, хотя в приватном каталоге это маловероятно). `entries.take(2048)` молча останавливает уборку старых `session-*` каталогов без диагностического счётчика.
- **Фикс для Волны 5:** сравнивать `file_name` с `SESSION_MARKER` через `eq_ignore_ascii_case` на Windows (внутри `dirs[0]` без вложенного совпадения) и при желании проверять сначала совпадения с префиксом `SESSION_PREFIX`.

---

## Что проверено и подтверждено как безопасное

- `throne-sys/src/windows/private.rs`: `verify_security` корректно вычисляет `offset_of!(ACCESS_ALLOWED_ACE, SidStart)` + `8 + 4 * SubAuthorityCount`; все `LocalAlloc`-указатели (`ConvertSidToStringSidW`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `GetSecurityInfo`, `CryptProtectData`/`CryptUnprotectData`) гарантированно освобождаются через RAII `Local` (`LocalFree`).
- `throne-sys/src/windows/proxy.rs`: `GlobalAlloc`-строки в `opts[2..]` освобождаются через `GlobalFree` даже при ошибке `from_wide` или `InternetQueryOptionW`; при применении временного системного прокси сохраняются исходные `flags`, `discovery`, `pac`, `bypass`, `server` для точного восстановления.
- `throne-sys/src/windows/dns.rs`: `is_loopback_luid` корректно читает `IfType` (`luid_value >> 48`), `guid_to_bytes`/`guid_from_bytes` обратимы, `ERROR_MORE_DATA` ограничен `MAX_DNS_REG_BYTES = 64 KiB`.
- `throne-sys/src/windows/mod.rs`: `Lock` помечен `!Send + !Sync` через `PhantomData<Rc<()>>`, поэтому `ReleaseMutex` всегда вызывается на потоке захвата; `WAIT_ABANDONED` корректно обрабатывается для восстановления после краха.
- `throne-sys/src/network.rs`: журнал восстановления записывается до первой системной записи (prefix-only rollback), внешние правки пользователя сохраняются (`preserved`), повреждённый журнал не перезаписывается и блокирует новые запуски.
- `throne-storage/src/snapshot.rs`: `fingerprint` удерживает `FILE_SHARE_READ` + `FILE_FLAG_OPEN_REPARSE_POINT` на время открытия SQLite; схема сверяется по `(name, sql)` против `v1.sql` + `PRAGMA quick_check(1)`; `restore_snapshot` сохраняет максимум счётчика HOTP.
- `throne-storage/src/migration.rs`: `Source::open` требует `CREATE TABLE ` (отклоняя `VIEW`, `TRIGGER`, `VIRTUAL TABLE`), задаёт `progress_handler` (защита от DoS) и ограничивает размер/число строк (`MAX_ROWS = 100_000`, `budget = 256 MiB`).
- `throne-ipc/src/client.rs`: `Client::connect` ограничивает чтение `stderr` до 96 байт и парсит только типизированный код `Error`; строгая проверка порядка ответов `self.answered.checked_add(1) == Some(*id)`; `Drop` сначала закрывает `outgoing`, затем `incoming`, затем ждёт 500 мс и завершает процесс.
