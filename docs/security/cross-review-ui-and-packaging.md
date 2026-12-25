# Adversarial Cross-Review: Rust UI, Windows Packaging, Rebrand Tooling & CI

**Reviewer:** Wave 4A (Core / Security Independent Reviewer)  
**Scope (read-only audit):**
- `rust-ui/src/**` (`main.rs`, `files.rs`, `state.rs`, `preferences.rs`, `journal.rs`, `validation.rs`, `platform.rs`, `core_client/{ipc.rs,mock.rs}`, `app/{mod.rs,dialogs.rs,groups.rs,routing.rs,credentials.rs,transfer.rs,backups.rs,archive.rs,exceptions.rs,rule_sets.rs}`)
- `rust-ui/tests/**` (`e2e_flows.rs`, `live_core.rs`)
- `packaging/rust-windows/**` (`build-portable.ps1`, `build-installer.ps1`, `installer.iss`, `package-config.json`)
- `tools/rebrand/**` (`extract-standalone.ps1`, `audit-brand-refs.ps1`)
- `.github/workflows/rust-ci.yml`
- `docs/security/ui-security-audit.md`

---

## Executive Summary

Качество `rust-ui` и скриптов упаковки заметно выше среднего: UI-клиент грамотно изолирован от `throne-core` через length-prefixed JSONL IPC, соблюдает redaction секретов, использует атомарную запись настроек, валидирует загружаемые файлы с проверкой размеров и symlink/reparse-point, а `build-portable.ps1` и `extract-standalone.ps1` не используют `Invoke-Expression` и контролируют допустимые пути/расширения.

Критических (`Critical`) уязвимостей удалённого выполнения кода или утечки секретов не обнаружено. Тем не менее независимое перекрёстное ревью выявило **2 High**, **5 Medium**, **3 Low** и **1 Info** находку, включая опасный сценарий принудительного завершения процессов в Inno Setup (способный оставить сломанный системный прокси/DNS Windows и убить посторонние `sing-box.exe`/`xray.exe`), некорректную константу `O_NOFOLLOW` на macOS/ARM64 Linux, расхождение лимита профилей `MAX_PROFILES` с контрактом ядра, невозможность упаковать бандленные `.srs` rule-set файлы и поломку `Cargo.lock --locked` при переименовании префикса крейтов в `extract-standalone.ps1`.

| Severity | Count | Finding IDs |
| --- | ---: | --- |
| Critical | 0 | — |
| High | 2 | `XUI-01`, `XUI-02` |
| Medium | 5 | `XUI-03`, `XUI-04`, `XUI-05`, `XUI-06`, `XUI-07` |
| Low | 3 | `XUI-08`, `XUI-09`, `XUI-10` |
| Info | 1 | `XUI-11` |

---

## Detailed Findings

### XUI-01 [High] — Installer force-kills `throne-core` (and its crash watcher) without OS proxy/DNS recovery, and globally kills unrelated `sing-box.exe`/`xray.exe`

- **Location:** `packaging/rust-windows/installer.iss:137-172`
- **Details:**
  1. `StopProcess('throne-core.exe', True)` сначала вызывает `taskkill /IM throne-core.exe` (отправка `WM_CLOSE`), затем при ненулевом коде возврата немедленно выполняет `taskkill /F /T /IM throne-core.exe`. Поскольку `throne-core.exe` не имеет GUI-окна (`CREATE_NO_WINDOW`), `WM_CLOSE` гарантированно не работает, и установщик **всегда** выполняет `/F /T` — жёстко убивая одновременно `throne-core.exe` **и** его дочерний процесс `watch` (`throne-core.exe watch`), который отвечает за откат системного прокси/DNS/TUN при падении ядра. Если пользователь запускает обновление или удаление поверх активного подключения с системным прокси/DNS, сетевые настройки Windows остаются сломанными.
  2. `throne-ui.exe` по умолчанию имеет `close_to_tray = true` (`rust-ui/src/preferences.rs:42`, `rust-ui/src/app/mod.rs:647`): при получении `WM_CLOSE` окно просто сворачивается в трей вместо завершения процесса. После 500 мс `installer.iss` добивает его через `taskkill /F /T /IM throne-ui.exe`, что снова убивает дерево процессов (`throne-ui` -> `throne-core` -> `watch`) без graceful `Shutdown`.
  3. `StopProcess('sing-box.exe', False)` и `StopProcess('xray.exe', False)` используют `taskkill /F /T /IM` по **глобальному имени образа** без фильтрации по пути установки `{app}`. Это принудительно завершает посторонние экземпляры `sing-box.exe` / `xray.exe` (например, legacy Throne, другие VPN-клиенты или локальные стенды разработчика).
- **Recommended Fix:**
  - В установщике/деинсталляторе определять процессы по полному пути внутри `{app}` (или использовать Windows Restart Manager / `WM_QUERYENDSESSION`, который `throne-ui` должен трактовать как безусловный выход игнорируя `close_to_tray`).
  - Не завершать `sing-box.exe` / `xray.exe` глобально по имени образа; после остановки `throne-core.exe` при наличии `%LOCALAPPDATA%\<AppDir>\core-v1\network.journal` (или всегда перед завершением операции) вызывать `"{app}\throne-core.exe" recover --data-dir "<dataDir>"` для гарантированного восстановления системного прокси/DNS.

---

### XUI-02 [High] — Hardcoded `O_NOFOLLOW = 0x20000` breaks Unix symlink protection on macOS and Linux ARM64

- **Location:** `rust-ui/src/files.rs:148-151`, `rust-ui/src/preferences.rs:181-184`
- **Details:**
  Оба файла под `#[cfg(unix)]` используют захардкоженный флаг:
  ```rust
  opts.custom_flags(0x20000);
  ```
  Значение `0x20000` соответствует `O_NOFOLLOW` **только** на Linux `x86_64` (и x86). На других поддерживаемых Unix-платформах значения отличаются:
  - **macOS (x86_64 / aarch64):** `O_NOFOLLOW = 0x0100` (`0x20000` — совершенно другой флаг `O_EVTONLY` / `0x8000` vs `O_SYMLINK = 0x200000`, и `open()` не отказывает в переходе по symlink!).
  - **Linux `aarch64`:** `O_NOFOLLOW = 0x10000`, а `0x20000` — это `O_LARGEFILE`!
  Хотя выше выполняется `fs::symlink_metadata(path)`, между `symlink_metadata` и `opts.open(path)` возникает классическое окно TOCTOU; последующая проверка `f.metadata()?.file_type().is_symlink()` не спасает, так как `fstat()` на уже открытом по symlink дескрипторе возвращает метаданные целевого файла (`is_symlink() == false`). В `docs/security/ui-security-audit.md` эта защита заявлена как закрытая для Unix.
- **Recommended Fix:**
  Добавить `libc` в `[target.'cfg(unix)'.dependencies]` (или определить точные `#[cfg(all(...))]` константы для `target_os = "macos"`, `target_os = "linux"` + `target_arch`) и передавать `libc::O_NOFOLLOW`.

---

### XUI-03 [Medium] — `MAX_PROFILES` in UI state is enforced globally across all groups instead of per group

- **Location:** `rust-ui/src/state.rs:554-556`
- **Details:**
  В `finish_profiles()` UI суммирует профили всех групп в один буфер `self.loading.profiles` и сравнивает общую сумму с `MAX_PROFILES` (`10_000`):
  ```rust
  if self.loading.profiles.len().saturating_add(items.len()) > MAX_PROFILES {
      return Err(Issue::Protocol);
  }
  ```
  В то же время `throne-core` (`rust-core/crates/throne-storage/src/catalog.rs:189` и `docs/contracts/core-ui-contract.md`) трактует `MAX_PROFILES` (`10_000`) как лимит **на одну группу** (при лимите до `2_048` групп). Если у пользователя есть две подписки по 6 000 профилей (полностью валидный каталог для `throne-core`), `rust-ui` при каждом обновлении каталога будет падать в `Phase::Offline` с ошибкой `Issue::Protocol` и отказывать в работе.
- **Recommended Fix:**
  Проверять `MAX_PROFILES` отдельно на каждую группу (с отдельным более высоким предохранителем на общий объём в памяти UI или ленивой подгрузкой профилей выбранной группы вместо полной выгрузки всех групп в `loading.profiles`).

---

### XUI-04 [Medium] — Packaging scripts forbid `.srs` files and omit bundled `rules/*.srs` assets

- **Location:** `packaging/rust-windows/build-portable.ps1:49`, `packaging/rust-windows/build-installer.ps1`
- **Details:**
  В `build-portable.ps1:49` расширение `.srs` внесено в `$forbiddenExt` (`@('.db', '.db-wal', '.db-shm', '.key', '.log', '.journal', '.srs')`), и скрипт копирует из `$EnginesDir` только `sing-box.exe` и `xray.exe`, не копируя подкаталог `rules/*.srs`.
  При этом `throne-engine/src/assets.rs` ищет предсобранные rule-sets (`geosite-*.srs`, `geoip-*.srs`, `throne-adblocksingbox.srs`) именно в `<engine_dir>/rules/`, а встроенный маршрут AdBlock/geosite опирается на их наличие. Из-за запрета `.srs` в staging-проверке упаковать бандленные `.srs` в portable/installer сборку невозможно.
- **Recommended Fix:**
  Разрешить предсобранные (read-only) `*.srs` строго внутри `engines\rules\` (отклоняя `managed-*.srs`, reparse points и любые `.srs` вне `engines\rules\`) и добавить опциональный/явный шаг копирования проверенных `.srs` из `$EnginesDir\rules` в `build-portable.ps1` (с отражением в `SHA256SUMS.txt`).

---

### XUI-05 [Medium] — `extract-standalone.ps1` corrupts `Cargo.lock` ordering for `--locked` builds and follows reparse points in `Copy-CleanTree`

- **Location:** `tools/rebrand/extract-standalone.ps1:79-107, 174, 218-221`
- **Details:**
  1. **Поломка `Cargo.lock --locked`:** Скрипт заменяет префикс `throne-` на `$CratePrefix-` прямо внутри `Cargo.lock` regex-подстановкой (`\bthrone-`), не пересортировывая массивы `[[package]]` и `dependencies` по алфавиту. Как только `$CratePrefix` сортируется иначе, чем `throne` (например, `acme` или `zephyr`), формат `Cargo.lock` перестаёт соответствовать каноническому порядку Cargo, и любая команда `cargo build --locked` / `cargo test --locked` в извлечённом репозитории падает с ошибкой необходимости обновить `Cargo.lock`.
  2. **ReparsePoint в `Copy-CleanTree`:** В отличие от `build-portable.ps1`, функция `Copy-CleanTree` (`lines 79-107`) не проверяет атрибут `ReparsePoint` перед чтением/копированием файлов и каталогов, поэтому при наличии symlink/junction в дереве исходников может утянуть внешние файлы в standalone-репозиторий.
  3. **Баг проверки корневых файлов (`line 89`):** Выражение `$parts[0..([Math]::Max(0, $parts.Length - 2))]` при `$parts.Length -eq 1` (файлы в корне репозитория) вычисляет `$parts[0..0]` — то есть проверяет имя самого файла против `$excludedDirNames` вместо родительских каталогов.
- **Recommended Fix:**
  - После regex-ребрендинга запускать `cargo metadata --offline` / `cargo generate-lockfile --offline` (или явно документировать и выполнять перегенерацию `Cargo.lock` для `rust-core/` и `rust-ui/`).
  - В `Copy-CleanTree` проверять `($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)` и пропускать/отклонять symlink/junction.
  - Заменить проверку родительских сегментов на `if ($parts.Length -gt 1) { $parts[0..($parts.Length - 2)] } else { @() }`.

---

### XUI-06 [Medium] — `rust-ui/src/core_client/mock.rs` diverges from live `throne-core` error codes and command semantics

- **Location:** `rust-ui/src/core_client/mock.rs:513-521, 560-562, 592-595, 618-622, 719-725`
- **Details:**
  Сравнение `mock.rs` с реальным `throne-core` (`commands.rs` и `catalog.rs`) выявило 5 расхождений контракта, из-за которых mock-тесты могут давать ложноположительные/ложноотрицательные результаты относительно живого ядра:
  1. **`DeleteGroup` (`lines 513-521`):** Проверяет `self.data.groups.len() <= 1` **раньше** проверки существования `id`. Если осталась 1 группа и передан несуществующий `id`, mock вернёт `Error::Conflict`, тогда как живой `throne-core` возвращает `Error::NotFound`.
  2. **`SaveProfile` (`lines 560-562`) и `DeleteProfiles` (`lines 592-595`):** При попытке изменить/удалить активный профиль mock возвращает `Error::Conflict`, тогда как живой `throne-core` (`commands.rs:278, 307`) возвращает `Error::Busy`.
  3. **`DeleteRoute` (`lines 719-725`):** Mock возвращает `Error::Conflict` как для активного маршрута (в ядре — `Error::Busy`), так и для последнего маршрута (в ядре `catalog.rs::delete_route` допускает удаление всех маршрутов, поскольку `Start.route_id` опционален).
  4. **`Import { replace: true }` (`lines 618-622, 883`):** Ветка `match` в mock обрабатывает только `replace: false`; вызов с `replace: true` проваливается в `_ => Err(Error::Unsupported)`, хотя в живом ядре `Import { replace: true }` поддерживается.
  5. **`DeleteGroup` без проверки `selector_refs`:** Mock не проверяет ссылки AutoSelector на удаляемую пустую группу, тогда как живое ядро возвращает `Error::Conflict`.
- **Recommended Fix:**
  Синхронизировать коды ошибок и порядок проверок в `mock.rs` с `throne-core` (`NotFound` перед `Conflict` в `DeleteGroup`, `Busy` для активного профиля/маршрута, поддержка `Import { replace: true }`, разрешение 0 маршрутов или согласованное уточнение контракта).

---

### XUI-07 [Medium] — CI workflow misses `main` branch triggers, Linux live-core E2E, and packaging/rebrand smoke checks

- **Location:** `.github/workflows/rust-ci.yml:3-6, 129-143`
- **Details:**
  1. Триггеры `push` и `pull_request` ограничены только веткой `branches: [rust]`. После слияния в `main` CI не будет запускаться на PR и коммиты в `main`.
  2. Интеграционные тесты `live_core` и `e2e_flows` запускаются только в Windows-джобе (`rust-ui-windows`), хотя в `rust-ui-linux` (`ubuntu-latest`) уже собирается `rust-core` и есть всё необходимое для прогона `live_core` и `e2e_flows` (без GUI-дисплея, так как они тестируют `Backend::Core` / `state` / `ipc`).
  3. PowerShell-скрипты `packaging/rust-windows/build-portable.ps1` (`-AllowMissingEngines`), `tools/rebrand/audit-brand-refs.ps1` и `tools/rebrand/extract-standalone.ps1 -DryRun` вообще не проверяются в CI — синтаксическая ошибка или регрессия в упаковке/ребрендинге не будет поймана автоматически.
- **Recommended Fix:**
  Добавить `main` в `branches`, запустить `cargo test --locked --test live_core --test e2e_flows` на `ubuntu-latest` и добавить в Windows-джобу smoke-шаг для `build-portable.ps1 -AllowMissingEngines`, `extract-standalone.ps1 -DryRun` и `audit-brand-refs.ps1`.

---

### XUI-08 [Low] — Inconsistent control/bidi character filtering in multi-file `Destination::Application` reader

- **Location:** `rust-ui/src/files.rs:155-167, 212-218`
- **Details:**
  Обычная функция `read()` (`lines 155-167`) последовательно отвергает `\n`, `\r`, `\0`, Unicode bidi-override (`is_bidi`) и zero-width символы (`is_zero_width`). В ветке выбора исполняемого файла для исключений (`FileJob::Read(None, Destination::Application)`, `lines 212-218`) выполняется только `!s.contains(['\n', '\r'])`. Риск частично компенсируется дальнейшей валидацией в `validation::application()`, но наличие двух разных уровней санитизации путей в `files.rs` создаёт риск обхода при повторном использовании механизма.
- **Recommended Fix:**
  Применять общую функцию санитизации пути/строки (запрет `\0`, `\r`, `\n`, bidi и zero-width) для всех путей, возвращаемых из файлового диалога `rfd`.

---

### XUI-09 [Low] — Subscription URL heuristic rejects valid HTTPS URLs containing `@` in query or path

- **Location:** `rust-ui/src/app/transfer.rs:47-57`
- **Details:**
  Функция `subscription(text: &str)` проверяет:
  ```rust
  !text.contains('@')
  ```
  по всей строке целиком. Это корректно отсекает `vless://...@...` и `https://user:pass@...`, но ошибочно блокирует легитимные HTTPS-подписки, где `@` встречается в пути или query-параметрах (например, `https://sub.example.org/api?account=user@domain.com` или `https://example.org/@profile/sub`). В результате UI молча направляет их в `PreviewImport` вместо `PreviewSource`.
- **Recommended Fix:**
  Использовать разбор URL (например, `validation::web_url(text)`), который проверяет именно отсутствие `username`/`password` в authority, а не глобальное отсутствие символа `@` во всей строке.

---

### XUI-10 [Low] — Uninstaller ignores `StopRunningApp` failure and removes `%LOCALAPPDATA%\ThroneNext` before network recovery

- **Location:** `packaging/rust-windows/installer.iss:179-208`
- **Details:**
  1. В `InitializeUninstall()` вызывается `StopRunningApp()`, но возвращаемое `Boolean` значение игнорируется (`Result := True` в любом случае). Если приложение запущено с правами администратора (например, в TUN-режиме), а деинсталлятор не смог его остановить, удаление продолжится и упадёт посередине на заблокированных бинарниках.
  2. В `CurUninstallStepChanged(usPostUninstall)` при согласии пользователя удаляется весь `%LOCALAPPDATA%\ThroneNext`, включая `core-v1\network.journal`, без предварительного вызова `throne-core.exe recover`. Если перед удалением системный прокси/DNS оставались активны, восстановить исходные сетевые настройки после удаления журнала уже невозможно.
- **Recommended Fix:**
  Проверять результат `StopRunningApp()` в `InitializeUninstall()` (прерывать или запрашивать закрытие при ошибке) и вызывать `throne-core.exe recover` до удаления `%LOCALAPPDATA%\<AppDir>` и бинарников `{app}`.

---

### XUI-11 [Info] — Enable live non-empty `DeleteGroup` conflict assertion in `e2e_flows.rs` (Wave 5 follow-up)

- **Location:** `rust-ui/tests/e2e_flows.rs:284-286`
- **Details:**
  В комментарии `e2e_01_catalog_groups_profiles_and_persistence` указано: *"the live core allows deleting a non-empty group (cascade), whereas the mock rejects it with `Conflict`"*. В рамках Волны 4A `throne-storage/src/catalog.rs::delete_group` приведён к единому контракту (`Error::Conflict` для непустой или единственной группы, `Error::NotFound` для несуществующей). В Волне 5 стоит обновить комментарий и добавить прямую проверку `Op::DeleteGroup { id: group_a }` -> `Issue::Conflict` в `e2e_01` для обоих бэкендов (live и mock).

---

## Verification Notes & Positive Controls Observed

- **IPC Framing & Secret Hygiene (`rust-ui/src/core_client/ipc.rs`, `journal.rs`):** Строгая проверка длины фрейма, защита от OOM при битом потоке, отсутствие логирования секретов (`Secret` редактируется в `Debug`), корректное закрытие stdin дочернего `throne-core` при штатном выходе.
- **UI Security Audit Alignment (`docs/security/ui-security-audit.md`):** Большинство ранее зафиксированных мер (проверка глубины/размера JSON, валидация `rule_set`, redaction в журнале, запрет `javascript:`/`file:` URL в `platform.rs`, атомарная запись `preferences.rs`) подтверждены кодом; единственное расхождение с заявленными гарантиями — `XUI-02` (`O_NOFOLLOW` на macOS/ARM64 Linux).
- **PowerShell & Rebrand Safety (`build-portable.ps1`, `build-installer.ps1`, `audit-brand-refs.ps1`):** Нет `Invoke-Expression`, корректная работа с `Join-Path`, проверка SHA-256 и `ReparsePoint` в `build-portable.ps1`, чистый regex-аудит бренд-ссылок.

## Recommended Priority for Wave 5
1. **Must-fix before release:** `XUI-01` (graceful shutdown + `recover` + path-scoped process stop in `installer.iss`), `XUI-02` (`libc::O_NOFOLLOW`), `XUI-03` (per-group `MAX_PROFILES` in UI state), `XUI-04` (bundled `engines/rules/*.srs` staging).
2. **Should-fix in Wave 5:** `XUI-05` (`extract-standalone.ps1` lockfile + reparse guard), `XUI-06` (`mock.rs` contract parity), `XUI-07` (CI `main` + Linux E2E + packaging smoke).
3. **Polish:** `XUI-08`, `XUI-09`, `XUI-10`, `XUI-11`.
