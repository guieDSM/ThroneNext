# Дистрибутив Windows x64 для Rust-клиента

Этот каталог содержит воспроизводимую сборку portable-архива (`.zip`) и установщика Inno Setup 6 (`.exe`) для новой реализации на Rust (`rust-ui/` + `rust-core/`). Старые Qt/NSIS-скрипты в `packaging/windows/` не используются и не изменяются.

## Состав

- [package-config.json](package-config.json) — единая точка настройки названия, версии, издателя, имён бинарников, каталогов данных и GUID установщика (готово к ребрендингу).
- [build-portable.ps1](build-portable.ps1) — собирает `<ArchivePrefix>-<Version>-windows-x64-portable.zip` и `.sha256` с проверкой отсутствия симлинков/reparse point и пользовательских данных. Внутри создаётся `SHA256SUMS.txt`.
- [installer.iss](installer.iss) — скрипт Inno Setup 6:
  - установка **per-user по умолчанию без прав администратора** с диалогом выбора per-machine;
  - ярлыки в меню Пуск и (опционально) на рабочем столе с явными `--core` и `--engine-dir`;
  - опциональный автозапуск (ветка `HKA\Software\Microsoft\Windows\CurrentVersion\Run`);
  - корректная остановка `throne-ui.exe`, `throne-core.exe`, `throne-mcp.exe`, `sing-box.exe`, `xray.exe` (строго внутри `{app}`) при обновлении и удалении;
  - чистое удаление с вопросом (по умолчанию «Нет»), удалять ли данные пользователя в `%LOCALAPPDATA%\<uiDataDirName>` и `%LOCALAPPDATA%\<coreDataDirName>`;
  - локализация RU/EN.
- [build-installer.ps1](build-installer.ps1) — автоматически ищет `ISCC.exe` (в `PATH`, `Program Files (x86)`, `Program Files`, `%LOCALAPPDATA%\Programs`), переиспользует проверенную сборку `build-portable.ps1`, компилирует `installer.iss` и пишет `.sha256`.

## Требования

1. Windows x64 и PowerShell 5.1+.
2. Rust 1.91+ GNU/MSVC для сборки `throne-ui.exe`, `throne-core.exe` и `throne-mcp.exe` в `--release`.
3. Внешние CLI-движки (`sing-box.exe`, `xray.exe`, при наличии `libcronet.dll` и `cronet-LICENSE`), собранные через `rust-core/scripts/build-engines.ps1`.
4. Для `.exe`-установщика — **Inno Setup 6** (`winget install JRSoftware.InnoSetup` или `https://jrsoftware.org/isdl.php`).

## Сборка

### 1. Бинарники

```powershell
# UI
cargo build --manifest-path rust-ui\Cargo.toml --release --locked
# Core + MCP
cargo build --manifest-path rust-core\Cargo.toml --bin throne-core --bin throne-mcp --release --locked
# Движки (опционально для тестового архива)
.\rust-core\scripts\build-engines.ps1
```

### 2. Portable-архив

```powershell
.\packaging\rust-windows\build-portable.ps1 `
  -UiExe .\rust-ui\target\release\throne-ui.exe `
  -CoreExe .\rust-core\target\release\throne-core.exe `
  -McpExe .\rust-core\target\release\throne-mcp.exe `
  -EnginesDir .\rust-core\target\engines `
  -OutputDir $env:TEMP\dist
```

Для тестовой сборки без скомпилированных Go-движков явно добавьте `-AllowMissingEngines` (в `engines/README.txt` будет отмечено отсутствие бинарников).

### 3. Установщик Inno Setup 6

```powershell
.\packaging\rust-windows\build-installer.ps1 `
  -UiExe .\rust-ui\target\release\throne-ui.exe `
  -CoreExe .\rust-core\target\release\throne-core.exe `
  -McpExe .\rust-core\target\release\throne-mcp.exe `
  -EnginesDir .\rust-core\target\engines `
  -OutputDir $env:TEMP\dist
```

При необходимости укажите путь вручную: `-IsccPath 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'`.

## Чеклист ребрендинга

1. Обновить все поля в [package-config.json](package-config.json):
   - `productName`, `displayName`, `publisher`, `homepageUrl`, `installDirName`, `archivePrefix`, `autoStartValueName`, `installerMutex`.
   - Сгенерировать новый GUID для `innoAppId` (сохранив двойную открывающую `{{` для препроцессора Inno Setup!).
   - Обновить `uiExe`, `coreExe`, `mcpBinary`, `uiDataDirName`, `coreDataDirName` синхронно с кодом Rust.
   - Указать путь к `.ico` в `iconFile` (относительно корня репозитория или абсолютный).
2. Проверить `LICENSE` в корне репозитория.

## Чеклист проверки выпуска

- Проверить совпадение контрольной суммы `.zip.sha256` и всех строк внутри `SHA256SUMS.txt`.
- Распаковать portable-архив в новую папку с пробелами в пути и запустить по `README-PORTABLE.txt`.
- Установить `.exe` от обычного пользователя (без UAC): проверить ярлыки, автозапуск, обновление поверх работающего приложения и удаление (с выбором «Нет» и «Да» для данных `%LOCALAPPDATA%`).
- Убедиться, что внутри архива/установщика нет `*.db`, `*.json` настроек, `*.key`, `*.log` и `storage.key`.
