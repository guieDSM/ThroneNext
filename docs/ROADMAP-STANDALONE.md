# План финального этапа: выделение в самостоятельный проект **Vaelis**

Текущая ветка `rust` содержит полную новую реализацию ядра (`rust-core/`, включая `throne-mcp`), клиента (`rust-ui/`), документации (`docs/`), упаковки (`packaging/rust-windows/`) и скриптов выделения (`tools/rebrand/`), написанную с нуля на Rust.

## 1. Интеграция, безопасность, фичи и техническая база (ЗАВЕРШЕНО)
- [x] Переключить зависимость `throne-ipc` в `rust-ui/Cargo.toml` с `vendor/throne-ipc` на `../rust-core/crates/throne-ipc` и удалить `rust-ui/vendor/`.
- [x] Закрыть 100% функциональный паритет ядра с legacy (`DNS`/`FakeIP`, TUN IPv6, share-ссылки, Clash YAML, подписки, Chrome Capture, `delete_group`, мигратор C++ БД, планировщик, cross-group AutoSelector).
- [x] Провести формальные Security Audit ядра (`SEC-01..13`), клиента (`UI-SEC-01..11`) и взаимные перекрёстные adversarial-ревью — закрыть все **16/16 `XCORE-*`** и **11/11 `XUI-*`**.
- [x] Провести живые автоматизированные тесты с реальными `sing-box.exe`, `xray.exe` и `libcronet.dll` (`live_engines.rs` 7/7, `e2e_07` UI↔Core↔`sing-box`, `live_core`, длинные пути Windows `>= 260`, Job Object cleanup, замеры RAM/CPU).
- [x] Реализовать 14 кураторских тем (включая чисто-чёрный монохром `Обсидиан` и светлый `Алебастр`), кастомизацию UI, редактор пользовательских тем, live hot-reload (0 ms CPU в трее) и идиоматичную адаптацию RU/EN.
- [x] Реализовать нативный stdio MCP-сервер `throne-mcp.exe` (26 инструментов, 6 ресурсов, 3 промпта, 3 режима доступа, redaction секретов, сквозной тест `e2e_08` `throne-mcp ↔ rust-ui ↔ throne-core`).
- [x] Подготовить и проверить Windows-пакетирование (`packaging/rust-windows/`), CI (`.github/workflows/rust-ci.yml`) и автовыделение (`tools/rebrand/` проверено для `Vaelis` / `GPL-3.0-only` с `must-rename: 0` и `--locked` компиляцией всех 3 бинарников).

## 2. Выделение в самостоятельный проект **Vaelis** (финальный шаг)
- [x] Утвердить название нового приложения (**Vaelis**) и лицензию (**`GPL-3.0-only`**).
- [x] Подготовить 5 концептов оригинального логотипа ([docs/design/logo-concepts/vaelis-logo-showcase.png](design/logo-concepts/vaelis-logo-showcase.png)).
- [ ] Выбрать финальный концепт логотипа Vaelis, собрать финальные `vaelis.png` / `vaelis.ico` / иконки трея и удалить `assets/throne.png`.
- [ ] Запустить `tools/rebrand/extract-standalone.ps1 -AppName "Vaelis" -CratePrefix "vaelis" -Publisher "Vaelis" -License "GPL-3.0-only" -Apply` в новый чистый Git-репозиторий (без legacy `src/`, `core/`, `CMakeLists.txt`).

## 3. Финальная ручная обкатка и выпуск v0.1.0
- [ ] Провести 1 живой ручной прогон с реальным внешним VPN-сервером на Windows (System Proxy, TUN + UAC, System DNS, переключение тем и запрос через `vaelis-mcp`).
- [ ] Собрать релизный portable zip + Windows-установщик Inno Setup (`Vaelis-0.1.0-windows-x64-setup.exe`) в GitHub Actions или локально с `ISCC.exe` и опубликовать первый релиз **Vaelis**.
