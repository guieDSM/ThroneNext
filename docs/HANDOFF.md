# Handoff: текущее состояние Rust-реализации (ветка `rust` → релиз **Vaelis**)

Этот файл — единая точка входа для следующего чата/агента. Здесь зафиксировано актуальное состояние ветки `rust` после полного цикла разработки, аудитов, живых тестов с движками, внедрения тем/кастомизации и MCP-сервера.

---

## 1. Структура Git и правила репозитория

- **`main`** — стабильный legacy-форк `ThroneNext` на C++/Qt/Go. **Не трогать.**
- **`rust`** (`origin/rust`) — полная новая реализация с нуля на Rust (`rust-core/`, `rust-ui/`, `docs/`, `packaging/rust-windows/`, `tools/rebrand/`, `.github/workflows/rust-ci.yml`).
- Рабочее дерево чистое, все коммиты проверены и запушены в `origin/rust`.
- **Политика пуша:** коммиты раскладываются аккуратно по разделам; `git push` выполняет только главный агент-координатор.

---

## 2. Утверждённые продуктовые решения владельца

- **Название нового самостоятельного приложения:** **Vaelis** (`vaelis-core`, `vaelis-ui`, `vaelis-mcp`).
- **Лицензия:** **`GPL-3.0-only`** (полноценный open-source VPN-клиент).
- Новая Rust-версия написана полностью с нуля и **не является форком Throne/Nekoray**. Миграция старых баз/профилей `ThroneNext` сохраняется только как опциональный односторонний импорт.
- **Концепты оригинального логотипа Vaelis готовы на выбор (студийный 3D PBR / Liquid Glass / SVG, без букв):** см. витрину [docs/design/logo-concepts/vaelis-logo-showcase.png](design/logo-concepts/vaelis-logo-showcase.png) (5 вариантов от Gemini Carbon: `1. Obsidian Veil`, `2. Hidden Alcove`, `3. Möbius Vortex`, `4. Titanium Shutter`, `5. Obsidian Weave` + реальные превью трея 64px/32px/16px на тёмном и светлом фоне).
- Подробный чеклист выделения: [docs/ROADMAP-STANDALONE.md](ROADMAP-STANDALONE.md) и автоматизация в [tools/rebrand/README.md](../tools/rebrand/README.md).

---

## 3. Что полностью реализовано и проверено

### Ядро и MCP (`rust-core/`, 12 крейтов)
- 11 крейтов ядра: `throne-vault`, `throne-model`, `throne-routing`, `throne-config`, `throne-subscription`, `throne-net`, `throne-storage`, `throne-sys`, `throne-engine`, `throne-ipc` (71 команда v1), `throne-core` (`throne-core.exe` ~7.75 MiB).
- **12-й крейт — нативный stdio MCP-сервер `throne-mcp`** (`throne-mcp.exe`, `#![forbid(unsafe_code)]`, 0 новых внешних зависимостей):
  - **0 RAM / 0% CPU в обычной работе** — процесс не работает в фоне, запускается AI-агентом (BB, Claude Code, Codex, Antigravity, Cursor, терминальные агенты) по требованию через stdio JSON-RPC 2.0 (`2025-03-26` / `2024-11-05`).
  - **26 инструментов** (диагностика `status_get`/`diagnostics_snapshot`/`logs_tail`/`route_explain`/`traffic_stats`/`profile_test`/`config_validate`, управление группами/профилями/маршрутами/исключениями/настройками/бэкапами/подключением, управление темами и оформлением UI с автопроверкой контраста WCAG 2.1), **6 MCP Resources**, **3 MCP Prompts**, 3 режима доступа (`--mode read-only` / `themes` / `full`), многоуровневое редактирование секретов (пароли/ключи/UUID/OTP никогда не отдаются агенту).
  - Документация: [docs/mcp/README.md](mcp/README.md).
- **Функциональный паритет с legacy:** закрыты DNS/FakeIP + `geosite-*`, TUN IPv6, share-ссылки (VLESS Reality `spx`, WS `?ed=`, gRPC `mode`/`authority`, Hysteria2 `pinSHA256`, Clash YAML `smux`/скорости), заголовки подписок, Chrome Tab-Capture на Windows, `delete_group` контракт, мигратор legacy C++ БД (`migration.rs`), планировщик автообновлений и cross-group AutoSelector.
- **Безопасность ядра:** 11 из 12 крейтов с `#![forbid(unsafe_code)]`, в `throne-sys` — `unsafe_op_in_unsafe_fn = "deny"` и `undocumented_unsafe_blocks = "deny"`. Закрыты все **SEC-01..13** и все **XCORE-01..16** (включая длинные пути Windows `\\?\` + SQLite `win32-longpath`, handle-based DACL файлов и каталогов, `CREATE_SUSPENDED` + Job Object + `ResumeThread`, `GetBestInterfaceEx` IPv4/IPv6, chunked IPC read, zero-alloc `json_size`).
  - Отчёты: [docs/security/core-security-audit.md](security/core-security-audit.md), [docs/security/cross-review-core.md](security/cross-review-core.md), [docs/architecture/core-architecture.md](architecture/core-architecture.md).
- **Тесты ядра:**
  - `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, **138 юнит/adversarial/MCP тестов PASS**, проверка IPC-схем (`71 commands and 7 example frames checked`).
  - **19+ живых тестов с реальными `sing-box.exe` + `xray.exe` + `libcronet.dll` PASS**, включая 7/7 `live_engines.rs` (прокси+трафик, Xray-мост, маршруты/`.srs`/исключения, 2-hop chain, URL-пробы/AutoSelector, `kill()` Job Object cleanup, длинный `--data-dir >= 260`).
  - Замеры ресурсов ([docs/testing/live-engine-verification.md](testing/live-engine-verification.md)): `throne-core.exe` — `11.9–17.0 MiB` WS (`2.04 MiB` Private), `0.0%` CPU.
  - Пройдена кросс-проверка Linux `x86_64-unknown-linux-gnu` (`check` + `clippy -D warnings`).

### UI, темы, кастомизация и RU/EN (`rust-ui/`)
- **Единая зависимость `throne-ipc`:** переключена на `../rust-core/crates/throne-ipc`, копия `rust-ui/vendor/` полностью удалена. `#![forbid(unsafe_code)]`, **0 `unwrap()`/`expect()`/`panic!()`** вне тестов.
- **14 встроенных тем (WCAG 2.1 AA/AAA) + полная кастомизация + live hot-reload:**
  - `apple-light`, `apple-dark`, `midnight-oled`, `graphite`, `nord-frost`, `warm-paper`, `catppuccin-mocha`, `emerald-night`, `rose-pine`, `solarized-light`, `high-contrast-light`, `high-contrast-dark`, а также чисто монохромные **`obsidian-mono` («Обсидиан» — чистый чёрный OLED без цветных акцентов)** и **`alabaster-mono` («Алебастр»)**.
  - Кастомизация в `Настройки → Оформление`: сетка 5×3 с мини-превью тем, произвольный акцент `#RRGGBB`, плотность (`compact`/`standard`/`comfortable`), масштаб шрифта (`85–130%`), скругления (`sharp`/`apple`/`soft`), узкий сайдбар, вкл/выкл графика скорости, встроенный редактор кастомных тем (`themes/<id>.json`) с живым WCAG-индикатором и JSON импортом/экспортом.
  - **Live Hot-Reload (`ThemeWatcher`):** мгновенно применяет темы, созданные агентом через `throne-mcp`, когда окно видимо (в трее — **0 опросов, 0 ms CPU**).
  - **Секция `Настройки → MCP`:** 3-режимный выбор (`Только чтение` / `Диагностика и темы` / `Полный доступ`) и 1-кликовое копирование JSON-конфига.
  - Свежие превью: [obsidian-mono.png](design/preview/obsidian-mono.png), [appearance.png](design/preview/appearance.png), [mcp.png](design/preview/mcp.png), [midnight-oled.png](design/preview/midnight-oled.png), [nord-frost.png](design/preview/nord-frost.png), [warm-paper.png](design/preview/warm-paper.png).
- **Идиоматичный RU/EN:** естественный русский интерфейс с сохранением устоявшихся технических терминов (`VLESS`, `Reality`, `WireGuard`, `DNS`, `TUN`, `SNI`, `TLS`, `SRS`, `OTP`, `MCP` и т.д.).
- **Безопасность UI:** закрыты все **UI-SEC-01..11** и все **XUI-01..11** (`libc::O_NOFOLLOW`, ANSI/Bidi/zero-width spoofing, UTS #46 bypass, image bombs, ReDoS, per-group `MAX_PROFILES`, паритет `mock.rs`).
  - Отчёты: [docs/security/ui-security-audit.md](security/ui-security-audit.md), [docs/security/cross-review-ui-and-packaging.md](security/cross-review-ui-and-packaging.md).
- **Тесты и ресурсы UI:**
  - `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, **78 unit + 8 `adversarial_ui` = 86/86 PASS**, `live_core` **1/1 PASS**, `e2e_flows` **8/8 PASS** (включая `e2e_07` с живым `sing-box.exe` и `e2e_08` с живым `throne-mcp.exe` ↔ `rust-ui` ↔ `throne-core.exe`).
  - Производительность: фильтрация 10k логов ускорена в **27×** (`0.24 ms`), простой в трее — **0 ms CPU (`0%`)**, `~72–82 MiB` Working Set, `Tray restore passed`.

### Дистрибутив, CI и выделение **Vaelis**
- **Windows-пакетирование:** [packaging/rust-windows/README.md](../packaging/rust-windows/README.md) — `build-portable.ps1` (проверен вживую с `throne-ui.exe` + `throne-core.exe` + `throne-mcp.exe` + `sing-box.exe`/`xray.exe`/`libcronet.dll` + `rules/*.srs` + `SHA256SUMS.txt`) и безопасный Inno Setup 6 `installer.iss` (path-scoped остановка процессов + обязательный `throne-core.exe recover`).
- **CI:** [.github/workflows/rust-ci.yml](../.github/workflows/rust-ci.yml) — Windows + Ubuntu (`fmt`, `clippy -D warnings`, `test`, IPC schema, `live_core`, `e2e_flows` с `throne-mcp`, smoke-проверки packaging/rebrand).
- **Автовыделение Vaelis:** [tools/rebrand/README.md](../tools/rebrand/README.md) — проверено вживую командой для `Vaelis` (`vaelis`, `GPL-3.0-only`): **`must-rename: 0`** и успешный `cargo check --locked --offline --all-targets` для всех 3 бинарников (`vaelis-core`, `vaelis-mcp`, `vaelis-ui`)!

---

## 4. Что осталось сделать (финальные ~3%)

1. **Выбор логотипа Vaelis владельцем:** выбрать 1 из 5 концептов в [vaelis-logo-showcase.png](design/logo-concepts/vaelis-logo-showcase.png) → сгенерировать финальные `vaelis.png`, мультиразмерный `vaelis.ico` и иконки трея (подключён / отключён).
2. **Чистый вынос в отдельный репозиторий `Vaelis` (`GPL-3.0-only`):** запустить `tools/rebrand/extract-standalone.ps1 -AppName "Vaelis" -CratePrefix "vaelis" -Publisher "Vaelis" -License "GPL-3.0-only" -IconPng ... -IconIco ... -Apply`, создать новый GitHub-репозиторий и собрать релизный portable zip + Inno Setup `Vaelis-Setup.exe` (в CI или локально после установки Inno Setup 6 `ISCC.exe`).
3. **Финальная ручная обкатка на реальном внешнем VPN-сервере:** живое подключение на Windows с реальным внешним сервером (системный прокси, TUN с UAC, системный DNS, переключение тем и тестовый вызов MCP от агента).
