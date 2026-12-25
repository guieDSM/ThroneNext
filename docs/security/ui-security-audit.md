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
| **Medium** | 4 | 4 | 0 |
| **Low** | 2 | 2 | 0 |
| **Info / Accepted Risk** | 1 | — | 1 |
| **Итого** | **8** | **7** | **1** |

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

## 6. Заключение

Клиент `rust-ui/` изначально спроектирован с чётким разделением ответственности (единая граница IPC с `throne-core`, отсутствие прямого доступа к движкам, сети ОС и базе данных, широкое применение `Secret`/`Zeroizing` и `strict_json`). В ходе формального аудита выявлено и устранено **7 находок** (1 High, 4 Medium, 2 Low), критических уязвимостей не обнаружено. Все исправления покрыты регрессионными юнит-тестами и проверены сквозным E2E-набором `rust-ui/tests/e2e_flows.rs` против живого `throne-core.exe`.
