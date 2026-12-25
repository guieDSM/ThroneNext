# Инструменты выделения и ребрендинга (`tools/rebrand/`)

Этот каталог автоматизирует финальный этап из [docs/ROADMAP-STANDALONE.md](../../docs/ROADMAP-STANDALONE.md): вынос чистой реализации на Rust (`rust-core/`, `rust-ui/`, `docs/`, `packaging/rust-windows/`) в новый самостоятельный репозиторий без legacy-кода `src/`, `core/` и `CMakeLists.txt`.

## Скрипты

- [audit-brand-refs.ps1](audit-brand-refs.ps1) — сканирует `rust-core/`, `rust-ui/`, `docs/`, `packaging/rust-windows/` и `.github/workflows/rust-ci.yml` и классифицирует каждое упоминание `throne`/`ThroneNext`/`nekoray`/`nekobox`/`neko` на три категории:
  1. `must-rename` — крейты, бинарники, заголовки окон, пути `%LOCALAPPDATA%`, пакет, иконка;
  2. `keep-legacy-migration` — односторонний импорт старых баз/профилей, AAD хранилища `throne/1/...`, схемы `throne://...`, совместимость `SelectorMode::Throne` и заголовок `X-Throne-Capture`;
  3. `docs-reference` — документация (`docs/`, `*.md`).
- [extract-standalone.ps1](extract-standalone.ps1) — безопасно копирует чистые директории в новый каталог и выполняет переименование (включая крейты `*-core`, `*-ui`, `*-mcp`, `package-config.json` с `mcpBinary` и MCP URI-схему). По умолчанию работает в режиме `-DryRun` (ничего не записывает). Для реального извлечения требуется `-Apply`.

## Пошаговый запуск

### 1. Проверить текущие упоминания бренда

```powershell
.\tools\rebrand\audit-brand-refs.ps1
# С выгрузкой подробного JSON-отчёта:
.\tools\rebrand\audit-brand-refs.ps1 -JsonOut "$env:TEMP\brand-audit.json"
```

### 2. Выполнить пробный прогон (`-DryRun`)

```powershell
.\tools\rebrand\extract-standalone.ps1 `
  -AppName "MyProxy" `
  -CratePrefix "myproxy" `
  -Publisher "MyOrg" `
  -License "GPL-3.0-only" `
  -TargetDir "C:\src\MyProxy"
```

### 3. Извлечь и переименовать проект (`-Apply`)

```powershell
.\tools\rebrand\extract-standalone.ps1 `
  -AppName "MyProxy" `
  -CratePrefix "myproxy" `
  -Publisher "MyOrg" `
  -License "GPL-3.0-only" `
  -TargetDir "C:\src\MyProxy" `
  -IconPng "C:\assets\myproxy.png" `
  -IconIco "C:\assets\myproxy.ico" `
  -Apply
```

### 4. Проверить сборку и тесты в новом каталоге

```powershell
cd C:\src\MyProxy
cargo check --manifest-path rust-core\Cargo.toml --all-targets
cargo check --manifest-path rust-ui\Cargo.toml --all-targets
```

После проверки выполните пункты из созданного `REBRAND-TODO.md` (замените логотип, если не передавали `-IconPng`/`-IconIco`, проверьте `LICENSE` и обновите `docs/`), затем выполните `git init` и первый коммит.
