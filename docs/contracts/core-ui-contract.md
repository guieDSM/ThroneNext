# ThroneNext Core ↔ UI, версия 1

Стороны контракта — настольный Rust-клиент и дочерний процесс `throne-core`. Один процесс обслуживает один экземпляр UI и владеет его SQLite, движками и системными настройками. Каталог функций прежнего клиента находится в [legacy-inventory.md](legacy-inventory.md).

## Подключение

UI подключает только библиотеку [throne-ipc](../../rust-core/crates/throne-ipc/src/lib.rs). Она экспортирует DTO через `throne_ipc::model`, операции `Request::new`, `read` и `write`. Источник истины для имён и типов — Rust-объявления [команд](../../rust-core/crates/throne-ipc/src/lib.rs), [профилей](../../rust-core/crates/throne-model/src/profile.rs), [правил](../../rust-core/crates/throne-model/src/policy.rs), [статистики](../../rust-core/crates/throne-model/src/telemetry.rs) и [ошибок](../../rust-core/crates/throne-model/src/lib.rs). В Cargo.toml UI, лежащем в rust-ui/, зависимость имеет вид

```toml
[dependencies]
throne-ipc = { path = "../rust-core/crates/throne-ipc" }
```

1. Запустить по доверенному абсолютному пути `throne-core serve`. Подключить отдельные анонимные каналы stdin и stdout. Не передавать дескрипторы другим процессам. Поток stderr не содержит протокольных сообщений. Не открывать управляющий TCP-порт.
2. Выделить один поток чтения, одну сериализованную очередь записи. При старте отправить `hello`. Сверить версию и capabilities с возможностями установленного пакета. Скрывать недоступные системные операции.
3. Отправить `subscribe`, `status`, `settings`, `groups`, `routes`. Профили и соединения запрашивать страницами. Обрабатывать события независимо от ожидаемых ответов. UI хранит состояние отображения, выбранные фильтры и локализацию.
4. При выходе отправить `shutdown`, дочитать stdout до EOF и дождаться процесса. Потеря stdin означает выход владельца. При обрыве очистить ожидающие запросы и начинать следующую сессию с hello. Мутирующие команды при переподключении автоматически не повторять.

## Формат

Сообщение — длина без заголовка, беззнаковый u32 little-endian, затем ровно столько байтов JSON UTF-8. Допустимы 1…16 777 216 байт. Обрыв заголовка или тела, неизвестная операция, дубликат ключа, некорректный JSON и превышение лимита нарушают протокол. Строка JSON не заканчивается специальным разделителем. Сырые журналы движка в stdout не попадают.

```json
{"version":1,"id":1,"command":{"op":"hello"}}
{"version":1,"id":2,"command":{"op":"subscribe","topics":["state","log","stats","catalog","jobs","capture"]}}
{"version":1,"id":3,"command":{"op":"profiles","group_id":1,"offset":0,"limit":100}}
{"version":1,"id":4,"command":{"op":"start","start":{"profile_id":7,"route_id":3,"system_proxy":false,"tun":false,"system_dns":false}}}
{"type":"response","id":2,"result":{"kind":"ok"}}
{"type":"error","id":4,"code":"engine_missing"}
{"type":"event","sequence":1,"event":{"kind":"catalog"}}
```

Запросы имеют строго возрастающий ненулевой u64 id. В ответе возвращается тот же id. У событий отдельный счётчик sequence. На пропуск события UI отвечает повторным чтением нужного снимка. Времена в хранилище и DTO — целые секунды Unix UTC, длительности с суффиксом ms — миллисекунды. Трафик хранится в байтах. ID сущностей — i64, при переносе возможен ID 0. Отрицательные значения прежних outbound обрабатываются при импорте. Пропущенный Option равнозначен null.

## Команды и события

| Операции | Успешный результат и использование |
|---|---|
| hello, subscribe, status, settings, set_settings | hello с версией, max_frame и capabilities, ok, status, settings, ok. subscribe заменяет набор тем, пустой список отключает поток. |
| groups, get_group, save_group, order_groups, delete_group | groups, group, id, ok, ok. Отсутствующий id при сохранении создаёт объект. В списке групп URL и HWID скрыты. |
| profiles, get_profile, save_profile, move_profiles, order_profiles, delete_profiles | profiles, profile, id, ok. У порядка передаётся полный список ID одной группы. get_profile возвращает секреты для редактора. |
| preview_import, import, export, refresh | preview, changes, export, job. Форматы экспорта json, links, base64. Обновление группы сообщает изменения через finished. Внешняя ссылка сама по себе не даёт согласия на сетевой запрос. |
| routes, get_route, save_route, delete_route, import_route, export_route, refresh_route | routes, route, id, ok, id, export, job. Для удалённого обновления сохраняются имя и настройки источника. |
| explain, exceptions, capture | decision, ok, ok. conditional перечисляет правила с недостатком данных. Событие capture показывает только кандидатов. UI отправляет exceptions после выбора. |
| validate, start, stop, recover | ok, status, status, status. Проверка плана и бинарников предшествует изменениям ОС. |
| stats, connections, history, reset_traffic | stats, connections, history, ok. Запрашивать доступ к деталям соединений только для видимой таблицы. |
| test, cancel, selector, select, recheck | job, ok, selection, ok, ok. Выбор члена автогруппы по стабильному ID. Тесты tcp, url, download, upload, exit_ip. |
| wireguard_keys, otp_list, otp_save, otp_import, otp_export, otp_code, otp_delete | keys, otp_list, id, id, export, code, ok. Ключ и одноразовый код выдаются только по явному запросу. |
| shutdown | ok и закрытие транспорта. |

Темы state, log, stats, catalog и capture соответствуют одноимённым вариантам Event. Тема jobs охватывает test и finished. Лог содержит уровень и закрытый перечень причин. Текст формирует UI. При выполнении фоновой задачи ответ job содержит идентификатор для cancel. Окончание задачи доставляется через finished с error или changes. Подписаться на jobs следует до запуска задачи.

## Ошибки

| Коды | Реакция UI |
|---|---|
| version_mismatch, handshake_required, invalid_frame | Прервать сессию, проверить комплектность пакета, начать с hello. |
| invalid_input, invalid_url, invalid_profile, invalid_route, invalid_config, invalid_subscription, limit_exceeded | Показать ошибку формы или импорта без исходной строки и без подстановки секретов в текст. |
| conflict, not_found, busy | Перечитать состояние, дождаться завершения задачи или снять активный профиль. |
| unsupported, permission_denied, unavailable, engine_missing | Проверить возможности, права сеанса и комплект движков. Не повышать права автоматически. |
| engine_rejected, engine_exited, recovery_required | Обновить status. При незавершённом восстановлении предложить recover и проверку системных настроек. |
| network, timeout, cancelled | Различать сбой связи, таймаут и отмену пользователем. |
| storage, io, secret_protection, internal | Не перезаписывать данные. Показать код и операцию без полного запроса, ответа или путей. |

## Границы доверия

Канал даёт все права владельца приложения, включая явный экспорт. Он предназначен для доверенного UI того же пользователя. Машинное расширение браузера, содержимое подписки и JSON профиля прав на запуск программ не получают. Нельзя перенаправлять IPC в файл или переносить сообщения в телеметрию. Импортируемые ссылки, настройки маршрутов, названия, адреса, URL и OTP следует отображать как обычный текст. Поле Secret сериализуется открытым текстом для выбранных операций и скрывается в Debug. Очистку буфера обмена и экрана редактора выполняет UI.
