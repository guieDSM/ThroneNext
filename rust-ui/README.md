# ThroneNext UI

Нативный клиент на Rust, eframe и egui с рендерером glow. В Windows доступны трей и глобальные клавиши. [Экраны](../docs/design/screens-and-flows.md) · [Дизайн-система](../docs/design/design-system.md) · [Интеграция](../docs/design/ui-core-requirements.md)

Выполняйте команды из `rust-ui/` с Rust 1.91 или новее. Проверено на Windows x64 с Rust 1.100.1 GNU.

```powershell
cargo run --locked -- --mock
cargo run --locked -- --empty --lang en --theme dark --no-save
cargo run --release --locked -- --preview-dir target/preview
cargo build --release --locked
```

По умолчанию используется демонстрационный каталог в памяти. Для настоящего ядра задайте доверенный исполняемый файл явно. Пример для установленного пакета

```powershell
.\target\release\throne-ui.exe --core "C:\ThroneNext\throne-core.exe" --engine-dir "C:\ThroneNext\engines"
```

Параметр `--data-dir` принимает абсолютный путь к базе ядра. `--no-tray` отключает трей. `--no-save` отключает сохранение предпочтений. В Windows клиент хранит их в `%LOCALAPPDATA%\ThroneNext-UI` раздельно для demo.json и ui.json. Генерация снимков работает только с демоданными.

```powershell
cargo fmt --check
cargo check --locked --all-targets
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo run --locked --release --example measure_lists
.\scripts\measure-idle.ps1
$env:THRONE_TEST_CORE = 'C:\ThroneNext\throne-core.exe'
cargo test --locked --test live_core -- --ignored
.\scripts\smoke-core.ps1 -Core $env:THRONE_TEST_CORE
```

Код экранов находится в `src/app`, палитры и компоненты в `src/design`, транспорт и деморежим в `src/core_client`. За переходы отвечает `src/state.rs`. Формы, поиск, валидация, маршруты, журнал, файлы, локализация и системные команды вынесены в отдельные модули. Исходная корона взята из `res/public/Throne.png`.
