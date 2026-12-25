# Formal Security & Resilience Audit — ThroneNext Rust UI (`rust-ui/`)

**Дата аудита:** 2026-12-25  
**Область охвата:** Весь исходный код крейта `rust-ui/` (`src/**/*.rs`, `src/lib.rs`, `src/main.rs`, `Cargo.toml`) — 40 модулей, а также граница IPC с `throne-ipc`.  
**Методология:** Полный line-by-line анализ всех `.rs` файлов `rust-ui/src/`, проверка модели угроз десктопного клиента, маскировки секретов, устойчивости буферов и ограничений памяти при длительной работе в трее, безопасности файловых операций/QR/буфера обмена/настроек, защиты от ReDoS, отказоустойчивости IPC-клиента и машины состояний `Store`, аудит `unsafe` (включая установку `#![forbid(unsafe_code)]`), плюс регрессионное тестирование (`cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, live E2E).

---

## 1. Модель угроз и границы доверия

### 1.1 Границы доверия (Trust Boundaries)

```mermaid
flowchart LR
    subgraph Untrusted["Недоверенные пользовательские и внешние вводы"]
        Clip["Буфер обмена / drag-and-drop"]
        Files["Импортируемые файлы (JSON, TXT, YAML, SRS, HAR, PNG/JPG QR)"]
        Forms["Поля ввода и фильтры поиска / regex"]
        Prefs["Локальные ui.json / demo.json"]
    end

    subgraph UI["rust-ui (eframe/egui, #![forbid(unsafe_code)])"]
        Val["Валидаторы (validation.rs, forms.rs, routes.rs)"]
        FilesW["Фоновый воркер файлов (files.rs, limits, nofollow)"]
        Journal["Ограниченный журнал + scrub (journal.rs)"]
        Store["Машина состояний Store (state.rs, MAX_PENDING=4)"]
        IPC["Фреймированный транспорт (core_client/ipc.rs)"]
    end

    subgraph Core["throne-core.exe (доверенный дочерний процесс)"]
        Daemon["throne-core serve (анонимные pipes stdin/stdout)"]
    end

    Clip --> FilesW
    Files --> FilesW
    Forms --> Val
    Prefs -->|symlink/reparse + size <= 512 KiB| UI
    FilesW -->|Secret / Zeroizing| Val
    Val --> Store
    Store <-->|Framed JSON <= 16 MiB, timeout 30s| IPC
    IPC <-->|stdin/stdout pipes, CREATE_NO_WINDOW| Daemon
    Daemon -->|Event::Log / Error codes| Journal
```

### 1.2 Цели безопасности
1. **Запрет утечки секретов:** share-ссылки (`vless://`, `vmess://`, `trojan://`, `ss://`, `ssr://`, `hysteria2://`, `tuic://`, `wireguard://`, `ssh://`, `http(s)://user:pass@`), `Authorization: Bearer`, `PrivateKey=`, `PresharedKey=`, OTP-секреты/коды, UUID и пароли прокси не должны попадать в `Journal`, экспорт `.log`, баннеры ошибок, уведомления (`toast`), `ui.json`/`demo.json` или отображаться в открытом виде при сворачивании в трей.
2. **Ограниченность памяти при длительной работе:** `Journal`, `Store::rates`, `Store::connections`, `Store::test_results`, `Store::queue`, `Preferences::favorites`, результаты QR/HAR и поля поиска строго ограничены по размеру и количеству элементов.
3. **Fail-closed при работе с ФС и изображениями:** отклонение симлинков и Windows reparse points (junctions), проверка типов файлов до чтения, лимиты `image::Limits` при декодировании PNG/JPEG для QR, защита от огромных входов в HAR/QR/буфере обмена и восстановление по умолчанию при битом `ui.json` (без затирания исходного файла).
4. **Безопасность фильтров и поиска:** использование линейного движка Rust `regex` с `size_limit`/`dfa_size_limit = 128 KiB`, `nest_limit = 32`, ограничением длины паттерна 512 байт и `char_limit` на полях поиска.
5. **Устойчивость IPC и отсутствие зависаний:** корректный переход в `Phase::Offline` при внезапном падении, битом кадре, несовпадении протокола или таймауте (30 с); защита от двойных кликов Connect/Disconnect/Shutdown; отсутствие автоматического повтора отменённых мутаций после потери сеанса.
6. **Полный отказ от `unsafe`:** клиент `rust-ui` не содержит ни одного `unsafe`-блока и компилируется с `#![forbid(unsafe_code)]`.

### 1.3 Вне модели угроз (Out of Scope)
- Вредоносное ПО, запущенное от имени того же пользователя ОС с правом чтения памяти процесса, доступа к буферу обмена или истории Win+V.
- Компрометация самого исполняемого файла `throne-core.exe` в доверенном каталоге установки (защищается правами установщика и ОС).

---

## 2. Сводка находок по уровню критичности

| Severity | Всего найдено | Исправлено в коде | Осознанный риск / ограничение |
|---|---:|---:|---:|
| **Critical** | 0 | 0 | 0 |
| **High** | 1 | 1 | 0 |
| **Medium** | 6 | 6 | 0 |
| **Low** | 3 | 3 | 0 |
| **Info / Accepted Risk** | 1 | — | 1 |
| **Итого** | **11** | **10** | **1** |

---

## 3. Подробный перечень находок и исправлений

### UI-SEC-01 [High] — Следование по симлинкам/reparse points и отсутствие лимитов в `preferences.rs`
- **Статус:** Исправлено
- **Файлы:** `rust-ui/src/preferences.rs`
- **Описание:**
  - `Preferences::load()` открывал `ui.json`/`demo.json` без проверки `symlink_metadata()`, флага `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` и типа файла (`is_file()`), что позволяло подсунуть симлинк, junction или специальный файл/FIFO. Также не проверялся размер файла до чтения и отсутствовал верхний предел числа элементов в `favorites: BTreeSet<Id>`.
  - `atomic_write()` не отклонял существующий симлинк/reparse point/каталог в целевом пути и не проверял, что родительский каталог не является reparse point.
  - `Preferences::save()` на Unix создавал каталог конфигурации с umask по умолчанию (`0755`), а не строго `0700`.
- **Исправление:**
  - Добавлены `is_reparse()` (`file_type().is_symlink()` + `FILE_ATTRIBUTE_REPARSE_POINT = 0x0400` на Windows) и `open_regular_nofollow()` (`O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`) с повторной проверкой метаданных на открытом дескрипторе.
  - В `Preferences::load()` добавлены проверки `meta.len() <= 512 KiB` и `prefs.favorites.len() <= 10_000`.
  - В `Preferences::save()` на Unix используется `DirBuilderExt::mode(0o700)` и проверка размера сериализованного JSON (`<= 512 KiB`).
  - В `atomic_write()` добавлена проверка `parent` (существующий каталог без reparse point) и целевого `file` (если существует — обычный файл без reparse point).
- **Регрессионный тест:** `preferences::tests::persists_only_local_state_and_honors_forget`.

### UI-SEC-02 [Medium] — Неполная валидация путей и отсутствие проверки reparse points в `core_client/ipc.rs`
- **Статус:** Исправлено
- **Файлы:** `rust-ui/src/core_client/ipc.rs`
- **Описание:** В отличие от `rust-core/crates/throne-ipc/src/client.rs` (SEC-08 в аудите ядра), `ipc.rs::local()` не отклонял `Component::CurDir` (`.`), символы `:` (NTFS ADS), завершающие точки/пробелы и зарезервированные имена устройств Windows (`CON`, `AUX`, `PRN`, `NUL`, `CLOCK$`, `CONIN$`, `CONOUT$`, `COM1`–`COM9`, `LPT1`–`LPT9`). `spawn()` также не проверял, что `executable` (и уже существующие `data_dir`/`engine_dir`) не являются симлинками или reparse points.
- **Исправление:** Синхронизирована строгая проверка Windows-путей в `local()`, добавлены проверки `symlink_metadata()` + `is_reparse()` в `spawn()` для `executable`, `data_dir` и `engine_dir`.
- **Регрессионный тест:** `core_client::ipc::tests::local_paths_never_come_from_an_import_or_network_share`.

### UI-SEC-03 [Medium] — Пробелы в маскировке секретов, управляющие символы и отсутствие верхнего лимита в `journal.rs`
- **Статус:** Исправлено
- **Файлы:** `rust-ui/src/journal.rs`
- **Описание:**
  - `scrub()` проверял `private_key`, `private-key`, `private key`, но пропускал слитное написание `PrivateKey=` (формат WireGuard), а также `pre-shared`, `pre_shared`, `psk:`, `bearer:`, `bearer=`, `bearer\t`, `proxy-authorization`, `set-cookie`, `session=`, `otp=`, `otp:`, `totp`, `hotp`, `passwd`, `pwd=`, `pass=`, `credential`.
  - Управляющие символы (например, ANSI ESC `\x1b`) не удалялись перед экспортом `throne.log` (риск log/terminal injection).
  - `Journal::new(limit)` и `set_limit(limit)` не ограничивали верхний предел (`10_000`) при прямом вызове вне `Preferences::load()`.
- **Исправление:** Расширен список секретных маркеров, добавлена очистка `char::is_control()` при разбиении на токены, установлено ограничение `limit.clamp(1, 10_000)` в `Journal::new()` и `set_limit()`.
- **Регрессионный тест:** `journal::tests::redacts_extended_secret_markers_and_raw_uuids`.

### UI-SEC-04 [Medium] — Неограниченный рост очереди и коллекций `Store` при аномальном потоке событий
- **Статус:** Исправлено
- **Файлы:** `rust-ui/src/state.rs`
- **Описание:**
  - При каждом пропуске `sequence` в `Frame::Event` клиент безусловно добавлял в `self.queue` новую пару `Status` + `Settings` без дедупликации (спам с пропусками номеров приводил к неограниченному росту `self.queue`).
  - `Event::Test` добавлял произвольные `profile_id` в `self.test_results` без верхней границы (до следующей перезагрузки каталога).
  - Пагинация `Purpose::Profiles` использовала `offset + n` без `checked_add` и без общего предела `MAX_PROFILES` (`10_000`).
  - Ошибка для устаревшего поколения `Purpose::Groups(g)` / `Purpose::Profiles(g, ..)` сбрасывала флаг `loading.waiting`.
- **Исправление:** Добавлена дедупликация `Status`/`Settings` при пропуске событий; `test_results` ограничен `MAX_PROFILES`; в пагинации профилей используются `checked_add` и проверка `<= MAX_PROFILES`; сброс `loading.waiting` выполняется только для текущего `loading.generation`.
- **Регрессионные тесты:** `state::tests::resync_on_event_gap_and_bounded_graph`, `state::tests::test_results_map_is_bounded_on_event_spam`.

### UI-SEC-05 [Medium] — Отсутствие nofollow/reparse-проверки при чтении файлов и лимитов вывода QR/HAR в `files.rs`
- **Статус:** Исправлено
- **Файлы:** `rust-ui/src/files.rs`
- **Описание:**
  - `files::read()` открывал файл без предварительного `symlink_metadata()` и `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` (риск подмены на симлинк/junction или блокировки на FIFO/специальном файле до проверки `is_file()`).
  - `qr_text()` декодировал все найденные QR-сетки без ограничения их числа, общего объёма результата и без затирания промежуточных `String` (`Zeroizing`).
  - `har_hosts()` перебирал весь массив `log.entries` без ограничения числа проверенных записей (при 8 МиБ мусорных записей без валидных хостов возможна избыточная нагрузка на CPU).
- **Исправление:** В `read()` добавлены `symlink_metadata()` + `open_nofollow()` и проверка `is_reparse()` на открытом дескрипторе. В `qr_text()` ограничены число кодов (`<= 32`) и суммарная длина (`<= MAX_DOCUMENT`) с обёрткой в `Zeroizing`/`Secret`. В `har_hosts()` добавлено ограничение `entries.iter().take(10_000)`.

### UI-SEC-06 [Low] — Поля без `char_limit`, NTFS ADS в `validation::application()` и регистрочувствительность схем
- **Статус:** Исправлено
- **Файлы:** `rust-ui/src/design/components.rs`, `rust-ui/src/app/credentials.rs`, `rust-ui/src/validation.rs`, `rust-ui/src/app/transfer.rs`, `rust-ui/src/app/route_import.rs`
- **Описание:**
  - Виджет `c::search()` не задавал `.char_limit`, что позволяло вставить многомегабайтный текст и вызвать тормоза при поиске и `to_lowercase()`.
  - Многострочный импорт OTP (`form.link.0`) в `credentials.rs` не имел `.char_limit(dto::MAX_DOCUMENT)`.
  - `validation::application()` допускал `:` в Windows-пути после буквы диска (например, `C:/dir:ads/app.exe`).
  - `transfer::subscription()` и `route_import.rs` проверяли `starts_with("https://")` регистрочувствительно и без проверки длины до base64-кодирования.
- **Исправление:** Добавлены `.char_limit(1024)` в `c::search()`, `.char_limit(dto::MAX_DOCUMENT)` в импорт OTP, проверка `!value[2..].contains(':')` в `application()`, а также регистронезависимая проверка `strip_scheme` + лимит `MAX_DOCUMENT / 4 * 3` перед `encode64`.
- **Регрессионные тесты:** `validation::tests::app_requires_full_path`, `app::transfer::tests::only_single_source_links_go_to_source_preview`.

### UI-SEC-07 [Low] — Отсутствие `#![forbid(unsafe_code)]`, неснятые глобальные обработчики трея/хоткеев и `unwrap()`
- **Статус:** Исправлено
- **Файлы:** `rust-ui/src/lib.rs`, `rust-ui/src/main.rs`, `rust-ui/src/platform.rs`, `rust-ui/src/routes.rs`
- **Описание:**
  - Крейт `rust-ui` фактически не содержал `unsafe`, но не фиксировал это атрибутом `#![forbid(unsafe_code)]`.
  - `Drop for Shell` сбрасывал `MenuEvent::set_event_handler(None)`, но оставлял глобальные коллбэки `TrayIconEvent` и `GlobalHotKeyEvent`.
  - `Document::from_route()` использовал `.as_object_mut().unwrap()`.
- **Исправление:** Добавлен `#![forbid(unsafe_code)]` в `lib.rs` и `main.rs`; очистка `TrayIconEvent` и `GlobalHotKeyEvent` добавлена в `Drop for Shell`; `.unwrap()` заменён на `.ok_or(Issue::InvalidRoute)?`.

### UI-SEC-08 [Informational / Accepted Risk] — Осознанные ограничения архитектуры и зависимостей
1. **Внутренние буферы `egui::TextEdit` и `serde_json::Value`:** история undo в `egui::TextEdit` и промежуточные DOM-деревья профилей/маршрутов не затираются через `zeroize` при освобождении. Смягчение: все секретные поля используют `.password(!reveal)`, при сворачивании в трей вызывается `mask_secrets()` (закрывает `Keys`, `OtpCode`, `Export`, `Archive` и сбрасывает `reveal`), а все пересылаемые и хранимые строковые секреты обёрнуты в `Secret`/`Zeroizing`.
2. **Чтение буфера обмена через `arboard`:** `arboard::Clipboard::get_text()` не имеет API с потоковым лимитом байт; ограничение `MAX_DOCUMENT` применяется сразу после чтения. История буфера обмена (например, Win+V) контролируется ОС.
3. **Сравнение `Secret` при автоочистке буфера:** `Clipboard::clear_own()` использует стандартный `PartialEq` (граница доверия — тот же пользователь рабочего стола).
4. **Чтение системных шрифтов:** `design/tokens.rs::install_fonts()` читает только фиксированные пути системных шрифтов с безопасным откатом к встроенным шрифтам `egui`.

### UI-SEC-09 [Medium] — Неполная очистка Unicode Bidi / zero-width символов и ANSI-последовательностей в `journal.rs`
- **Статус:** Исправлено (Волна 3B)
- **Файлы:** `rust-ui/src/journal.rs`, `rust-ui/src/validation.rs`
- **Описание:**
  - `scrub()` удалял лишь управляющие символы (`char::is_control()`), оставляя хвосты ANSI CSI/OSC/DCS/C1-последовательностей (например, `[31m` после `\x1b[31m`), символы Unicode Bidi Override/Isolate (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`), а также zero-width символы (`U+200B..=U+200D`, `U+FEFF`, `U+2060`).
  - Невидимые или ESC-вставки внутри секретного маркера (например, `pass\u{200b}word=secret`, `to\u{202e}ken: ...`, `sec\x00ret=...`, `auth\x1b[31morization: ...`) позволяли обойти `SECRET_MARKERS`.
- **Исправление:**
  - Добавлена однопроходная функция `strip_ansi_and_spoofing()` (очищает CSI, OSC, DCS/SOS/PM/APC, 2/3-байтовые ESC включая `ESC ( B`, C1 CSI `U+009B`, control, Bidi и zero-width символы, нормализует пробелы), вызываемая **до** проверки `SECRET_MARKERS` и токенизации.
  - Переиспользование буфера `scratch` в `Journal` одновременно убрало тысячи временных аллокаций при фильтрации и записи строк (см. `measure_lists`).
- **Регрессионные тесты:** `journal::tests::redacts_extended_secret_markers_and_raw_uuids`, `adversarial_ui::journal_strips_bidi_ansi_and_control_spoofing_and_blocks_marker_evasion`.

### UI-SEC-10 [Medium] — Тихое удаление zero-width/Bidi символов парсерами IDNA/URL и пробелы в валидации путей/маршрутов
- **Статус:** Исправлено (Волна 3B)
- **Файлы:** `rust-ui/src/validation.rs`, `rust-ui/src/core_client/ipc.rs`, `rust-ui/src/files.rs`, `rust-ui/src/routes.rs`
- **Описание:**
  - При прогоне `adversarial_ui.rs` обнаружено, что `url::Host::parse` (UTS #46 IDNA) молча вырезает `U+200B`, пропуская `"exam\u{200b}ple.org"` как `Ok("example.org")`. Аналогично `Url::parse` в `web_url()` и `resolver()` мог нормализовать невидимые символы до проверки.
  - `validation::application()` не отклонял forward-slash UNC-пути (`//server/share/app.exe`), зарезервированные имена устройств Windows (`CLOCK$`, `CON`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), завершающие точки/пробелы в сегментах и Bidi/zero-width символы.
  - `ipc.rs::local()` использовал `char::is_numeric` (пропускал не-ASCII цифры вроде `²`) и не отклонял Bidi/zero-width символы.
  - `files.rs::read()` для `Destination::Application` не отклонял `\n`/`\r`/`\0`/Bidi/zero-width (в отличие от multi-file picker).
  - `routes.rs::Document::try_from()` не проверял верхний предел `rules.len() <= dto::MAX_RULES`.
- **Исправление:** Вынесены общие предикаты `is_bidi()`, `is_zero_width()`, `is_windows_reserved_name()` (строго ASCII-цифры); усилены `validation::{name, host, web_url, resolver, application}`, `ipc::local()`, `files::read()` и `Document::try_from()`.
- **Регрессионные тесты:** `adversarial_ui::{validation_and_ipc_reject_hostile_paths_ports_hosts_and_urls, routes_reject_corrupt_oversized_nested_and_source_injected_documents, files_reject_image_bombs_corrupt_images_and_hostile_har_or_import_files}`.

### UI-SEC-11 [Low] — Приём `[]` и дублирующихся ключей в `preferences.rs`, переполнение `sequence + 1` в `state.rs` и остатки `unwrap()`/`expect()`
- **Статус:** Исправлено (Волна 3B)
- **Файлы:** `rust-ui/src/preferences.rs`, `rust-ui/src/state.rs`, `rust-ui/src/app/mod.rs`, `rust-ui/src/app/preview.rs`, `rust-ui/src/design/tokens.rs`, `rust-ui/src/core_client/mock.rs`
- **Описание:**
  - `Preferences::load()` использовал `serde_json::from_reader` напрямую, из-за чего пустой массив `[]` (благодаря `#[serde(default)]`) принимался как `Ok(Preferences::default())` вместо `Err(Issue::Storage)`, а дублирующиеся ключи не отвергались.
  - `state.rs::accept()` вычислял `self.sequence + 1` без `checked_add`, а также отправлял `Effect::Event` для неиспользуемых UI событий (`State`, `Stats`, `Catalog`, `Test`).
  - Вне `#[cfg(test)]` оставалось 6 вызовов `.unwrap()`/`.expect()` (`design/tokens.rs`, `app/mod.rs`, `app/preview.rs`, `core_client/mock.rs`).
- **Исправление:** `Preferences::load()` переведён на `dto::strict_json` с обязательной проверкой `value.is_object()`. В `state.rs` используется `checked_add(1)`/`saturating_add`, а в `effects` передаются только `Capture`/`Log`/`Finished`. Все 6 не-тестовых `.unwrap()`/`.expect()` удалены (теперь **0** в `rust-ui/src/` вне `#[cfg(test)]`).
- **Регрессионные тесты:** `adversarial_ui::{preferences_handle_corrupt_oversized_and_unknown_files_cleanly, store_handles_u64_max_sequence_repeats_rollbacks_and_5000_event_spam}`.

---

## 4. Аудит по подсистемам

| Модуль / подсистема | Проверенные контроли безопасности и отказоустойчивости | Вердикт |
|---|---|---|
| `journal.rs` | Кольцевой буфер `1..=10_000` (UI-SEC-03); обрезка строк до 4096 байт по `floor_char_boundary`; очистка URL (`://`), `user:pass@`, UUID, `PrivateKey=`, `PresharedKey=`, OTP, Bearer, cookies, паролей и управляющих символов; безопасные regex через `validation::name_filter`. | **Проверено, усилено (UI-SEC-03)** |
| `validation.rs`, `forms.rs` | Строгие проверки `host`, `port`, `interval`, `web_url` (без `user:pass@`, control chars, `\`), `resolver`, `site` (с учётом PSL, без query/path), `application` (без `..`, `.`, wildcards, `:`, UI-SEC-06), `settings`, `system_dns`, ReDoS-safe `name_filter` (`size_limit=128 KiB`, `nest_limit=32`, `<=512` байт). | **Проверено, усилено (UI-SEC-06)** |
| `files.rs` | Фоновый поток (`1` активная задача); `symlink_metadata` + `nofollow` (UI-SEC-05); `image::Limits` (`4096x4096`, `64 MiB`); лимит QR (`<=32` кодов, `<=MAX_DOCUMENT`, `Zeroizing`); лимит генерации QR (`<=4096` байт); HAR редуцируется до уникальных доменов (`<=256`, `<=10_000` записей); автоочистка буфера обмена через 30 с (при неизменности текста) и в `Drop`. | **Проверено, усилено (UI-SEC-05)** |
| `preferences.rs` | Не хранит URL, профили, ключи и логи; `#[serde(deny_unknown_fields)]`; атомарная запись через `NamedTempFile` + `sync_all` + `persist`; защита от симлинков/reparse points; лимиты 512 KiB и `favorites <= 10_000`; `0700` на Unix; при битом JSON исходный файл не перезаписывается. | **Проверено, усилено (UI-SEC-01)** |
| `core_client/ipc.rs` | Выделенные потоки `core-session`, `core-events`, `core-commands`; `CREATE_NO_WINDOW`; `stderr` отброшен; строгий `local()` без `..`, `.`, UNC, ADS и устройств Windows; проверка `!is_reparse` на бинарнике и каталогах (UI-SEC-02); таймаут завершения 30 с + принудительный `kill()` при зависании. | **Проверено, усилено (UI-SEC-02)** |
| `state.rs` | Окно `MAX_PENDING = 4`, таймаут 30 с на любой запрос и на ожидание выхода после `Shutdown`; дедупликация `Status`/`Settings` при event gap; лимиты `rates <= 60`, `connections <= 10_000`, `test_results <= MAX_PROFILES`, пагинация с `checked_add` (UI-SEC-04); отброс всех отложенных мутаций при `offline()`; защита от двойного `Connect`/`Disconnect`/`Shutdown`; сохранение `Hello` перед `Shutdown`. | **Проверено, усилено (UI-SEC-04)** |
| `routes.rs`, `app/rule_editor.rs` | `strict_json` с лимитом `MAX_DOCUMENT` и запретом дубликатов ключей; `without_sources` скрывает `remote_url` и `rule_set[].origin` из редактора, JSON-предпросмотра и экспортов; проверка `prevent_modifications` и `remote` на клиенте (плюс проверка в ядре); отсутствие `unwrap()` в `from_route()` (UI-SEC-07). | **Проверено, усилено (UI-SEC-07)** |
| `app/mod.rs`, `app/credentials.rs`, `app/transfer.rs`, `app/archive.rs`, `app/backups.rs` | `mask_secrets()` при скрытии в трей; предупреждение и подтверждение перед сохранением/экспортом ключей и архива миграции; поблочная валидация `Archive::append` (непрерывность, `MAX_ASSET`, синтаксис JSON); явный предпросмотр импорта профилей/маршрутов/подписок; `char_limit` в поиске и импорте OTP (UI-SEC-06); локализованные тексты ошибок без внутренних трассировок. | **Проверено, усилено (UI-SEC-06)** |
| `platform.rs`, `platform/event_loop.rs` | Нет открытых сокетов, прокси или изменений ОС; откат частично зарегистрированных хоткеев; очистка всех 3 глобальных обработчиков событий в `Drop` (UI-SEC-07); отсутствие секретов в меню трея и tooltip. | **Проверено, усилено (UI-SEC-07)** |
| `design/*`, `search.rs`, `i18n.rs` | Кэшированный индекс профилей без клонирования каталога; виртуализированные `ScrollArea::show_rows` и `combo`; контраст палитр >= 4.5 (проверено автотестом); отсутствие опасных операций. | **Проверено, без уязвимостей** |

---

## 5. Инвентаризация `unsafe`

Вся кодовая база `rust-ui/` содержит **0** блоков `unsafe` (включая `src/`, `tests/` и `examples/`). С введением `#![forbid(unsafe_code)]` в `rust-ui/src/lib.rs` и `rust-ui/src/main.rs` компилятор принудительно гарантирует отсутствие `unsafe` в клиенте наряду с 10 из 11 крейтов `rust-core/`.

---

## 6. Закрытие находок перекрёстного ревью Волны 5B (`XUI-02`, `XUI-03`, `XUI-08`, `XUI-09`) и аудит `themes/*.json`

| ID | Уровень | Статус | Файлы и детали исправления |
|---|---|---|---|
| **XUI-02** | High | **Исправлено** | `rust-ui/Cargo.toml`, `Cargo.lock`, `src/files.rs`, `src/preferences.rs`: захардкоженный Unix-флаг `0x20000` заменён на `libc::O_NOFOLLOW` через `[target.'cfg(unix)'.dependencies] libc = "0.2"` (крейт `libc 0.2.191` уже присутствовал в `Cargo.lock` и оффлайн-кэше). Хелперы `is_reparse()` и `open_regular_nofollow()` объединены в `files.rs` и переиспользуются в `preferences.rs` и `design/themes.rs`. Добавлен юнит-тест `files::tests::nofollow_open_reads_regular_file_and_checks_platform_flag`. |
| **XUI-03** | Medium | **Исправлено** | `rust-ui/src/state.rs`: лимит `MAX_PROFILES` (`10 000`) теперь проверяется **на каждую группу** (`loading.group_count`), а не суммарно по всем группам; введён отдельный безопасный общий потолок `MAX_TOTAL_PROFILES = 100_000` (и для `test_results`). Добавлен юнит-тест `state::tests::profile_limit_is_enforced_per_group_with_total_ceiling` (2×6000 профилей загружаются без ошибки, >10000 в одной группе отклоняются с `Issue::Protocol`). |
| **XUI-08** | Low | **Исправлено** | `rust-ui/src/files.rs`: добавлена единая функция `sanitize_app_path()` (отклоняет `\0`, `\r`, `\n`, `is_bidi`, `is_zero_width`), используемая как в `files::read(..., Destination::Application)`, так и в `FileJob::Read(None, Destination::Application)`. Добавлен юнит-тест `files::tests::sanitize_app_path_rejects_control_bidi_and_zero_width`. |
| **XUI-09** | Low | **Исправлено** | `rust-ui/src/app/transfer.rs`: проверка `!text.contains('@')` в `subscription()` заменена на `validation::web_url(text).is_ok()`, чтобы ссылки с `@` в query (например, `https://sub.example.org/api?account=user@domain.com`) корректно распознавались как подписки, а URL с `user:pass@` по-прежнему отклонялись. |

### Дополнительные исправления Волны 5B
- **XUI-01 / XUI-10** (`packaging/rust-windows/installer.iss`, `rust-ui/src/app/mod.rs`): удалён глобальный `taskkill /IM sing-box.exe` / `xray.exe`; остановка процессов выполняется строго по `ExecutablePath` внутри `{app}`; перед удалением файлов и `%LOCALAPPDATA%` вызывается `"{app}\throne-core.exe" recover --data-dir "<dataDir>"`; `InitializeUninstall()` проверяет возврат `StopRunningApp()` и прерывает удаление при неудаче. В `app/mod.rs` повторный `WM_CLOSE` для уже скрытого в трее окна (например, от установщика или Restart Manager) инициирует реальное завершение вместо повторного скрытия. Принятое ограничение: `winit 0.30.13` под `#![forbid(unsafe_code)]` не предоставляет безопасного события для `WM_QUERYENDSESSION`/`WM_ENDSESSION`.
- **XUI-04** (`packaging/rust-windows/build-portable.ps1`, `package-config.json`): разрешены read-only бандленные `*.srs` строго внутри `engines\rules\` с отклонением `managed-*.srs` и любых reparse points; файлы включаются в `SHA256SUMS.txt`.
- **XUI-05** (`tools/rebrand/extract-standalone.ps1`): в `Copy-CleanTree` добавлены проверки на `ReparsePoint` для файлов и каталогов, исправлен обход корневых файлов (`$parts.Length -gt 1`), добавлена оффлайн-перегенерация `Cargo.lock` (`cargo generate-lockfile --offline`, флаг `-RegenerateLockfile`).
- **XUI-06** (`rust-ui/src/core_client/mock.rs`): поведение mock-ядра синхронизировано с `throne-core` (`DeleteGroup`: `NotFound` перед `Conflict` + проверка `selector_refs`; `SaveProfile`/`DeleteProfiles`/`DeleteRoute` на активном элементе → `Error::Busy`; разрешено удаление последнего маршрута; поддержан `Import { replace: true }`).
- **XUI-07** (`.github/workflows/rust-ci.yml`): добавлена ветка `main`, Linux-артефакт и прогон `live_core`/`e2e_flows` на `ubuntu-latest`, а также Windows smoke-проверка `build-portable.ps1 -AllowMissingEngines`, `audit-brand-refs.ps1` и `extract-standalone.ps1 -DryRun`.

### Аудит безопасности пользовательских тем (`<ui_dir>/themes/<id>.json`) и live hot-reload
1. **Валидация идентификатора и путей:** `<id>` проверяется строгим ASCII-правилом `^[a-z0-9][a-z0-9_-]{0,47}$` с отклонением зарезервированных имён Windows; `theme.id` обязан совпадать с именем файла `<id>.json`.
2. **Защита от симлинков и переполнения:** каталог `themes/` и каждый файл проверяются через `symlink_metadata()` + `is_reparse()` + `open_regular_nofollow()` (`FILE_FLAG_OPEN_REPARSE_POINT` / `libc::O_NOFOLLOW`), размер ограничен `32 KiB`, количество загружаемых файлов — `64`.
3. **Строгая схема:** `dto::strict_json` (запрет дубликатов ключей и глубокой вложенности), `#[serde(deny_unknown_fields)]`, обязательная `schema_version == 1`, проверка всех цветов строго как `#RRGGBB`, `font_scale` в `85..=130`, очистка текстовых полей от control/Bidi/zero-width символов; битые файлы безопасно пропускаются без падения UI.
4. **Безопасность hot-reload:** `ThemeWatcher` работает **только** при видимом (несвёрнутом) окне, проверяет лишь метаданные (`mtime`, `len`) не чаще 1 раза в секунду (или при получении фокуса) и не читает тело файлов без изменений; в трее таймеры и опросы полностью отключены (`0 ms` CPU).
5. **Безопасность MCP-сниппета:** по умолчанию переключатель режима выставлен в `--read-only` (диагностика и темы без мутаций сети); копирование сниппета не затрагивает ключи/профили.
6. **Контрастность WCAG 2.1:** все 12 встроенных тем проверены автотестом (`>= 4.5:1` AA, а `high-contrast-light` и `high-contrast-dark` — `>= 7.0:1` AAA); `accent_override` автоматически подбирает контрастные `on_primary` и `tint` для любого `#RRGGBB`.

---

## 7. Заключение

Клиент `rust-ui/` изначально спроектирован с чётким разделением ответственности (единая граница IPC с `throne-core`, отсутствие прямого доступа к движкам, сети ОС и базе данных, широкое применение `Secret`/`Zeroizing` и `strict_json`). В ходе формального аудита и adversarial-тестирования (Волна 3B) выявлено и устранено **10 находок** (1 High, 6 Medium, 3 Low), а в Волне 5B закрыты все находки перекрёстного ревью **`XUI-01..11`** и добавлена безопасная подсистема тем с WCAG-валидацией и нулевой нагрузкой hot-reload в трее. Все исправления покрыты регрессионными юнит-тестами, детерминированным набором `rust-ui/tests/adversarial_ui.rs` и сквозным E2E-набором `rust-ui/tests/e2e_flows.rs` против живого `throne-core.exe`.
