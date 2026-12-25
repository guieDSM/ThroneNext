//! Shared language, status messages and locale-aware units. A pair is
//! required at each call site, so there is no missing-key fallback.
use crate::{core_client::Log, state::Phase, validation::Issue};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    Ru,
    En,
}

impl Lang {
    pub const fn t<'a>(self, ru: &'a str, en: &'a str) -> &'a str {
        match self {
            Self::Ru => ru,
            Self::En => en,
        }
    }
    pub fn cancel(self) -> &'static str {
        self.t("Отмена", "Cancel")
    }
    pub fn save(self) -> &'static str {
        self.t("Сохранить", "Save")
    }
    pub fn close(self) -> &'static str {
        self.t("Закрыть", "Close")
    }
    pub fn edit(self) -> &'static str {
        self.t("Изменить", "Edit")
    }
    pub fn delete(self) -> &'static str {
        self.t("Удалить", "Delete")
    }
    pub fn add(self) -> &'static str {
        self.t("Добавить", "Add")
    }
    pub fn import(self) -> &'static str {
        self.t("Импорт", "Import")
    }
    pub fn export(self) -> &'static str {
        self.t("Экспорт", "Export")
    }
    pub fn settings(self) -> &'static str {
        self.t("Настройки", "Settings")
    }
    pub fn name(self) -> &'static str {
        self.t("Название", "Name")
    }
    pub fn proxy(self) -> &'static str {
        self.t("Системный прокси", "System proxy")
    }
    pub fn system_dns(self) -> &'static str {
        self.t("Системный DNS", "System DNS")
    }
    pub fn server(self) -> &'static str {
        self.t("Сервер", "Server")
    }
    pub fn route(self) -> &'static str {
        self.t("Маршрут", "Route")
    }
    pub fn group(self) -> &'static str {
        self.t("Группа", "Group")
    }
    pub fn connect(self) -> &'static str {
        self.t("Подключить", "Connect")
    }
    pub fn disconnect(self) -> &'static str {
        self.t("Отключить", "Disconnect")
    }
    pub fn exception(self) -> &'static str {
        self.t("Добавить исключение", "Add exception")
    }
    pub fn demo(self) -> &'static str {
        self.t("Деморежим", "Demo mode")
    }
    pub fn demo_detail(self) -> &'static str {
        self.t(
            "Данные для примера. Сеть не меняется, изменения действуют до выхода.",
            "Sample data only. Your network is unchanged. Edits last until you quit.",
        )
    }
    pub fn refresh(self) -> &'static str {
        self.t("Обновить", "Refresh")
    }
    pub fn latency(self, latency: Option<u32>, failed: bool) -> String {
        if failed {
            self.t("Нет ответа", "No reply").into()
        } else if let Some(ms) = latency {
            format!("{} {}", ms, self.t("мс", "ms"))
        } else {
            self.t("Нет замера", "Untested").into()
        }
    }
    pub fn phase(self, phase: Phase) -> &'static str {
        match phase {
            Phase::Loading => self.t("Запуск ядра…", "Starting core…"),
            Phase::Idle => self.t("Отключено", "Disconnected"),
            Phase::Connecting => self.t("Подключение…", "Connecting…"),
            Phase::Online => self.t("Подключено", "Connected"),
            Phase::Disconnecting => self.t("Отключение…", "Disconnecting…"),
            Phase::Recovering => self.t("Восстановление…", "Restoring…"),
            Phase::Offline => self.t("Ядро недоступно", "Core unavailable"),
            Phase::Closing => self.t("Завершение работы…", "Shutting down…"),
        }
    }

    pub fn bytes(self, value: u64) -> String {
        let units = match self {
            Self::Ru => ["Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ", "ЭБ"],
            Self::En => ["B", "KB", "MB", "GB", "TB", "PB", "EB"],
        };
        let mut n = value as f64;
        let mut i = 0;
        while n >= 1024. && i + 1 < units.len() {
            n /= 1024.;
            i += 1;
        }
        let mut v = if i == 0 || n >= 100. {
            format!("{n:.0}")
        } else {
            format!("{n:.1}")
        };
        if self == Self::Ru {
            v = v.replace('.', ",");
        }
        format!("{} {}", v, units[i])
    }
    pub fn speed(self, value: u64) -> String {
        format!("{}{}", self.bytes(value), self.t("/с", "/s"))
    }

    pub fn profiles(self, count: usize) -> String {
        let noun = match self {
            Self::Ru if (11..=14).contains(&(count % 100)) => "профилей",
            Self::Ru => match count % 10 {
                1 => "профиль",
                2..=4 => "профиля",
                _ => "профилей",
            },
            Self::En if count == 1 => "profile",
            Self::En => "profiles",
        };
        format!("{count} {noun}")
    }

    pub fn outbound(self, raw: &str) -> &str {
        match raw {
            "direct" => self.t("Напрямую", "Direct"),
            "proxy" => self.t("Прокси", "Proxy"),
            "reject" | "block" => self.t("Блокировать", "Block"),
            "warp-bypass" => "WARP",
            "hijack-dns" => self.t("Перехват DNS", "DNS hijack"),
            _ => raw,
        }
    }
    pub fn log(self, event: Log) -> &'static str {
        match event {
            Log::Started => self.t("Подключение установлено", "Connection established"),
            Log::Stopped => self.t("Соединение закрыто", "Connection closed"),
            Log::EngineFailure => self.t("Ошибка сетевого движка", "Network engine error"),
            Log::Recovery => self.t(
                "Восстановление параметров сети",
                "Restoring network settings",
            ),
            Log::Refresh => self.t("Обновление подписки", "Subscription refresh"),
            Log::RuleSet => self.t("Обновление набора правил", "Rule set update"),
            Log::Probe => self.t("Проверка серверов", "Server test"),
            Log::Storage => self.t("Хранилище профилей", "Profile storage"),
            Log::Monitoring => self.t("Мониторинг соединений", "Connection monitoring"),
            Log::Capture => self.t("Проверка вкладки", "Tab capture"),
        }
    }

    pub fn error(self, issue: Issue) -> &'static str {
        match issue {
            Issue::Name => self.t(
                "Введите название длиной до 128 символов.",
                "Enter a name of up to 128 characters.",
            ),
            Issue::Host => self.t(
                "Проверьте имя узла или IP-адрес.",
                "Check the host name or IP address.",
            ),
            Issue::Port => self.t(
                "Укажите порт от 1 до 65535.",
                "Enter a port from 1 to 65535.",
            ),
            Issue::ProxyAuth => self.t(
                "Введите имя и пароль прокси до 255 байт. В имени нельзя использовать двоеточие.",
                "Enter a proxy username and password of up to 255 bytes each. Omit colons from the username.",
            ),
            Issue::NoListener => self.t(
                "Включите локальный прокси или выберите TUN либо локальный DNS без системного прокси.",
                "Enable the local proxy or use TUN or local DNS with system proxy off.",
            ),
            Issue::TimeServer => self.t(
                "Проверьте адрес, порт и интервал NTP.",
                "Check the NTP host, port and interval.",
            ),
            Issue::DnsAnswer => self.t(
                "Задайте домены и хотя бы один корректный адрес IPv4 или IPv6.",
                "Enter domains and at least one valid IPv4 or IPv6 address.",
            ),
            Issue::Endpoint => self.t(
                "Проверьте лимиты тестов и срок хранения статистики.",
                "Check test limits and history retention.",
            ),
            Issue::Dns => self.t(
                "Проверьте адреса и порт DNS.",
                "Check the DNS addresses and port.",
            ),
            Issue::SystemDns => self.t(
                "Для системного DNS включите порт 53 и укажите IP прямого DNS вне loopback.",
                "System DNS requires port 53 and a direct DNS IP outside loopback.",
            ),
            Issue::Bypass => self.t(
                "Проверьте исключения прокси. Допустимо до 128 адресов и масок.",
                "Check proxy exclusions. Use up to 128 hosts or patterns.",
            ),
            Issue::Url => self.t(
                "Нужна ссылка HTTPS без логина, пароля и фрагмента.",
                "Use a public HTTPS link without credentials or a fragment.",
            ),
            Issue::Interval => self.t(
                "Интервал обновления должен быть от 30 до 43 200 минут.",
                "Set the refresh interval to 30 through 43,200 minutes.",
            ),
            Issue::Address => self.t(
                "Проверьте домен, IP-адрес или подсеть.",
                "Check the domain, IP address or subnet.",
            ),
            Issue::Application => self.t(
                "Выберите исполняемый файл или укажите полный путь к нему.",
                "Choose an executable or enter its full path.",
            ),
            Issue::Duplicate => self.t(
                "Все выбранные адреса уже идут напрямую.",
                "All selected addresses already go directly.",
            ),
            Issue::EmptySelection => self.t(
                "Выберите хотя бы один элемент.",
                "Select at least one item.",
            ),
            Issue::InvalidRoute => self.t(
                "Проверьте формат профиля маршрутизации и условия правил.",
                "Check the routing profile format and rule conditions.",
            ),
            Issue::Chain => self.t(
                "Выберите от 1 до 16 разных серверов. Цепочка не может включать саму себя.",
                "Choose 1 to 16 distinct servers. A chain cannot include itself.",
            ),
            Issue::Checksum=>self.t("Сверьте SHA-256 с источником файла. Нужны 64 шестнадцатеричных знака.", "Verify the SHA-256 with the file provider. Enter 64 hexadecimal characters."),
            Issue::RuleTag=>self.t("Для метки используйте до 96 латинских букв, цифр и знаков . _ -", "Use up to 96 letters (A–Z), digits or . _ - for a tag."),
            Issue::Tls=>self.t("Проверьте название профиля TLS и границы диапазонов.","Check the TLS profile name and the range limits."),
            Issue::Pattern => self.t(
                "Проверьте регулярное выражение. Предел длины — 512 байт.",
                "Check the regular expression. The limit is 512 bytes.",
            ),
            Issue::Selector => self.t(
                "Проверьте ограничения автовыбора и двухбуквенные коды стран через запятую.",
                "Check selector limits and use comma-separated two-letter country codes.",
            ),
            Issue::InvalidProfile => self.t(
                "Профиль не прошёл проверку. Проверьте поля и формат.",
                "Profile validation failed. Check the fields and format.",
            ),
            Issue::Password => self.t(
                "Для этого протокола нужен пароль.",
                "This protocol requires a password.",
            ),
            Issue::Uuid => self.t("Проверьте UUID пользователя.", "Check the user UUID."),
            Issue::Json => self.t(
                "Проверьте синтаксис JSON и отсутствие повторяющихся ключей.",
                "Check JSON syntax and duplicate keys.",
            ),
            Issue::GroupNotEmpty => self.t(
                "Сначала переместите профили в другую группу.",
                "Move profiles to another group first.",
            ),
            Issue::TooLarge => self.t(
                "Превышен допустимый размер данных.",
                "Data exceeds the size limit.",
            ),
            Issue::Encoding => self.t(
                "Нужен текст UTF-8 или корректная строка base64.",
                "Use UTF-8 text or valid base64.",
            ),
            Issue::Permission => self.t(
                "Недостаточно прав. Проверьте разрешения ядра.",
                "Permission denied. Check core privileges.",
            ),
            Issue::Busy => self.t(
                "Дождитесь завершения текущей операции.",
                "Wait for the current operation to finish.",
            ),
            Issue::Missing => self.t(
                "Объект не найден. Обновите данные и проверьте выбор.",
                "Item not found. Refresh the list and check the selection.",
            ),
            Issue::Active => self.t(
                "Сначала отключитесь от сервера.",
                "Disconnect from the server first.",
            ),
            Issue::Last => self.t(
                "Оставьте хотя бы один профиль маршрутизации.",
                "Keep at least one routing profile.",
            ),
            Issue::Unsupported => self.t(
                "Эта функция недоступна в текущей сборке ядра.",
                "This core build does not support the operation.",
            ),
            Issue::Timeout => self.t(
                "Время ожидания истекло. Проверьте состояние ядра.",
                "Request timed out. Check core status.",
            ),
            Issue::CoreExit=>self.t("Ядро завершилось с ошибкой. После повторного запуска проверьте состояние сети.","The core exited with an error. Reconnect and check the network state."),
            Issue::Offline => self.t(
                "Связь с ядром потеряна. Состояние сети неизвестно.",
                "Core connection lost. Network status is unknown.",
            ),
            Issue::Protocol => self.t(
                "Версия или ответ ядра не подходит этому клиенту.",
                "The core version or response is incompatible.",
            ),
            Issue::Conflict => self.t(
                "Данные изменились. Обновите список и повторите действие.",
                "Data changed. Refresh the list and try again.",
            ),
            Issue::File => self.t(
                "Не удалось прочитать или сохранить файл. Проверьте доступ.",
                "Could not read or write the file. Check permissions.",
            ),
            Issue::Clipboard => self.t(
                "Буфер обмена недоступен или не содержит текста.",
                "Clipboard unavailable or empty.",
            ),
            Issue::Shortcut => self.t(
                "Сочетание клавиш занято. Выберите другое.",
                "Shortcut unavailable. Choose another one.",
            ),
            Issue::NoQr => self.t(
                "QR-код не найден. Выберите другое изображение.",
                "No QR code found. Choose another image.",
            ),
            Issue::Network => self.t(
                "Сетевая ошибка. Проверьте соединение и повторите попытку.",
                "Network error. Check your connection and retry.",
            ),
            Issue::EngineMissing => self.t(
                "Движок не найден. Проверьте комплект поставки ядра.",
                "Engine missing. Check the core installation.",
            ),
            Issue::EngineStopped => self.t(
                "Движок остановился. Проверьте настройки и журнал.",
                "The engine stopped. Check settings and logs.",
            ),
            Issue::Recovery => self.t(
                "Не удалось восстановить параметры сети. Повторите восстановление.",
                "Network settings still need to be restored. Retry recovery.",
            ),
            Issue::Cancelled => self.t("Операция отменена.", "Operation cancelled."),
            Issue::Storage => self.t(
                "Ошибка хранилища. Проверьте права доступа и место на диске.",
                "Storage error. Check permissions and disk space.",
            ),
        }
    }
}

pub fn duration(seconds: i64) -> String {
    let secs = seconds.max(0);
    format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

pub fn timestamp(seconds: i64) -> String {
    duration(seconds.rem_euclid(86400))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn russian_plurals_and_units_are_localized() {
        for (n, expected) in [
            (0, "0 профилей"),
            (1, "1 профиль"),
            (2, "2 профиля"),
            (11, "11 профилей"),
            (23, "23 профиля"),
            (111, "111 профилей"),
        ] {
            assert_eq!(Lang::Ru.profiles(n), expected);
        }
        assert_eq!(Lang::En.profiles(1), "1 profile");
        assert_eq!(Lang::Ru.speed(1536), "1,5 КБ/с");
        assert_eq!(Lang::En.speed(1536), "1.5 KB/s");
        assert_eq!(duration(90062), "25:01:02");
        assert_eq!(timestamp(90062), "01:01:02");
    }
    #[test]
    fn phase_and_error_text_changes_with_locale() {
        for p in [
            Phase::Loading,
            Phase::Online,
            Phase::Idle,
            Phase::Offline,
            Phase::Disconnecting,
            Phase::Connecting,
            Phase::Recovering,
            Phase::Closing,
        ] {
            assert_ne!(Lang::Ru.phase(p), Lang::En.phase(p));
        }
        for error in [
            Issue::Name,
            Issue::Host,
            Issue::Port,
            Issue::Endpoint,
            Issue::NoListener,
            Issue::ProxyAuth,
            Issue::Tls,
            Issue::TimeServer,
            Issue::DnsAnswer,
            Issue::Dns,
            Issue::SystemDns,
            Issue::Bypass,
            Issue::Url,
            Issue::Interval,
            Issue::Address,
            Issue::Application,
            Issue::Duplicate,
            Issue::EmptySelection,
            Issue::InvalidRoute,
            Issue::InvalidProfile,
            Issue::Chain,
            Issue::Selector,
            Issue::Pattern,
            Issue::RuleTag,
            Issue::Checksum,
            Issue::Password,
            Issue::Uuid,
            Issue::Json,
            Issue::GroupNotEmpty,
            Issue::TooLarge,
            Issue::Encoding,
            Issue::Permission,
            Issue::Busy,
            Issue::Missing,
            Issue::Active,
            Issue::Last,
            Issue::Unsupported,
            Issue::Timeout,
            Issue::Offline,
            Issue::CoreExit,
            Issue::Protocol,
            Issue::Conflict,
            Issue::File,
            Issue::Clipboard,
            Issue::Shortcut,
            Issue::NoQr,
            Issue::Network,
            Issue::EngineMissing,
            Issue::EngineStopped,
            Issue::Recovery,
            Issue::Cancelled,
            Issue::Storage,
        ] {
            let ru = Lang::Ru.error(error);
            let en = Lang::En.error(error);
            assert!(!ru.is_empty() && !en.is_empty());
            assert_ne!(en, ru, "missing locale pair for {error:?}");
        }
        for log in [
            Log::Started,
            Log::Stopped,
            Log::EngineFailure,
            Log::Recovery,
            Log::Refresh,
            Log::RuleSet,
            Log::Probe,
            Log::Storage,
            Log::Monitoring,
            Log::Capture,
        ] {
            assert_ne!(Lang::Ru.log(log), Lang::En.log(log), "log {log:?}");
        }
        for theme in &crate::design::themes::BUILTIN_THEMES {
            assert!(!theme.name_ru.is_empty() && !theme.name_en.is_empty());
            assert_ne!(theme.name(Lang::Ru), theme.name(Lang::En));
        }
        for d in crate::design::themes::Density::ALL {
            assert_ne!(d.label(Lang::Ru), d.label(Lang::En));
        }
        assert_ne!(
            crate::design::themes::CornerStyle::Sharp.label(Lang::Ru),
            crate::design::themes::CornerStyle::Sharp.label(Lang::En)
        );
        assert_ne!(
            crate::design::themes::CornerStyle::Soft.label(Lang::Ru),
            crate::design::themes::CornerStyle::Soft.label(Lang::En)
        );
    }
}
