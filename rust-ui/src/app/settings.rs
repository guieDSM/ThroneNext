//! Presentation preferences apply immediately. Engine preferences form one
//! checked snapshot across tabs and are never applied while typing.
use super::*;
use crate::model::Settings;
mod answers;
mod appearance;
mod tls;
pub(super) use answers::Answer;
use answers::list as answers;

#[derive(Default, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Section {
    #[default]
    General,
    Appearance,
    Network,
    Dns,
    Tun,
    Security,
    Core,
    Mcp,
}

pub(super) struct Draft {
    original: Settings,
    value: Settings,
    bypass: String,
    original_bypass: String,
    reveal: bool,
}

impl Draft {
    fn new(settings: &Settings) -> Self {
        let bypass = settings.bypass.join("\n");
        Self {
            original: settings.clone(),
            value: settings.clone(),
            original_bypass: bypass.clone(),
            bypass,
            reveal: false,
        }
    }
    pub(super) fn changed(&self) -> bool {
        self.bypass != self.original_bypass || self.original != self.value
    }
    fn build(&self, system_dns: bool) -> Checked<Settings> {
        let mut value = self.value.clone();
        value.bypass = self
            .bypass
            .split(['\n', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        validation::settings(&value)?;
        if system_dns {
            validation::system_dns(&value.dns)?;
        }
        Ok(value)
    }
}

#[derive(Default)]
pub(super) struct SettingsView {
    pub tab: Section,
    pub draft: Option<Draft>,
    pub migration: Option<dto::Migration>,
    pub assets: Option<Vec<dto::RuleSetInfo>>,
    pub requested_migration: bool,
    pub theme_editor: appearance::ThemeEditor,
}

fn header(ui: &mut Ui, title: &str) {
    ui.add_space(8.);
    c::section(ui, title);
    ui.add_space(2.);
}

pub(super) fn number<N: egui::emath::Numeric>(
    ui: &mut Ui,
    label: &str,
    value: &mut N,
    min: N,
    max: N,
    suffix: &str,
) {
    c::line(ui, 38., |ui| {
        let name = ui.label(label);
        c::trailing(ui, |ui| {
            ui.add_sized(
                [110., layout::CONTROL],
                egui::DragValue::new(value).range(min..=max).suffix(suffix),
            )
            .labelled_by(name.id);
        });
    });
}

fn options<T: Copy + PartialEq>(ui: &mut Ui, label: &str, value: &mut T, entries: &[(T, &str)]) {
    c::line(ui, 38., |ui| {
        ui.label(label);
        c::trailing(ui, |ui| {
            for &(v, name) in entries.iter().rev() {
                c::choice(ui, value, v, name);
            }
        });
    });
}

fn select<T: Copy + PartialEq>(ui: &mut Ui, label: &str, value: &mut T, entries: &[(T, &str)]) {
    c::line(ui, 38., |ui| {
        ui.label(label);
        c::trailing(ui, |ui| {
            c::combo(ui, label, value, entries, 225.);
        });
    });
}

fn status(ui: &mut Ui, label: &str, value: &str) {
    c::line(ui, 29., |ui| {
        ui.label(label);
        c::trailing(ui, |ui| {
            c::secondary(ui, value);
        });
    });
}

impl App {
    pub(super) fn settings_page(&mut self, ui: &mut Ui) {
        use Section::*;
        let l = self.prefs.lang;
        if self.store.ready_settings
            && self
                .settings
                .draft
                .as_ref()
                .is_none_or(|d| !d.changed() && d.original != self.store.settings)
        {
            self.settings.draft = Some(Draft::new(&self.store.settings));
        }
        if self.settings.tab == Section::Network
            && self.store.link.ready()
            && self.settings.assets.is_none()
            && !self.store.pending(Purpose::AssetChoices)
        {
            self.settings.assets = Some(vec![]);
            self.store.queue(Op::RuleSets {}, Purpose::AssetChoices);
        }
        let dirty = self.settings.draft.as_ref().is_some_and(Draft::changed);
        let conflict = self
            .settings
            .draft
            .as_ref()
            .is_some_and(|d| d.original != self.store.settings);
        c::line(ui, 40., |ui| {
            c::title(ui, l.settings());
            if dirty {
                c::trailing(ui, |ui| {
                    ui.add_enabled_ui(
                        self.store.link.ready() && !conflict && self.store.ready_settings,
                        |ui| {
                            if c::primary(ui, l.save(), "").clicked() {
                                self.save_settings();
                            }
                        },
                    );
                    if c::quiet(ui, l.cancel()).clicked() {
                        self.settings.draft = Some(Draft::new(&self.store.settings));
                        self.store.issue = None;
                    }
                });
            }
        });
        ui.add_space(9.);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 4.;
            ui.spacing_mut().item_spacing.y = 4.;
            for (tab, label) in [
                (General, l.t("Общие", "General")),
                (Appearance, l.t("Оформление", "Appearance")),
                (Network, l.t("Сеть", "Network")),
                (Dns, "DNS"),
                (Tun, "TUN"),
                (Security, l.t("Защита", "Security")),
                (Core, l.t("Ядро", "Core")),
                (Mcp, "MCP"),
            ] {
                c::choice(ui, &mut self.settings.tab, tab, label);
            }
        });
        if conflict && dirty {
            ui.colored_label(
                Palette::get(ui).warning,
                l.t(
                    "Настройки ядра изменились. Отмените правки, чтобы загрузить новую версию.",
                    "Core settings changed. Cancel your edits to reload the latest version.",
                ),
            );
        }
        ui.add_space(4.);
        ScrollArea::vertical()
            .id_salt(("prefs", self.settings.tab))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                match self.settings.tab {
                    General => self.general(ui),
                    Appearance => self.appearance_settings(ui),
                    Security => self.security(ui),
                    Core => self.core_settings(ui),
                    Mcp => self.mcp_settings(ui),
                    other => {
                        let Some(draft) = &mut self.settings.draft else {
                            c::secondary(
                                ui,
                                l.t("Ожидание настроек ядра…", "Waiting for core settings…"),
                            );
                            return;
                        };
                        let mut answer = None;
                        ui.add_enabled_ui(
                            self.store.ready_settings && self.store.link.ready(),
                            |ui| match other {
                                Network => network(
                                    ui,
                                    draft,
                                    l,
                                    &self.store,
                                    self.settings.assets.as_deref().unwrap_or_default(),
                                ),
                                Dns => {
                                    dns(ui, &mut draft.value.dns, l);
                                    answer = answers(ui, &mut draft.value.dns, l);
                                }
                                Tun => tun(ui, &mut draft.value.tun, l),
                                _ => {}
                            },
                        );
                        if let Some(form) = answer {
                            self.show(Dialog::Answer(form));
                        }
                    }
                }
            });
    }

    pub(super) fn save_settings(&mut self) {
        let Some(draft) = &self.settings.draft else {
            return;
        };
        if !draft.changed() {
            return;
        }
        if self.store.settings != draft.original {
            self.report(Issue::Conflict);
            return;
        }
        match draft.build(self.store.link.desired.system_dns) {
            Ok(value) => {
                if self.store.link.running()
                    && let Err(e) = validation::listener(&value, &self.current_plan())
                {
                    self.settings.tab = Section::Network;
                    self.report(e);
                    return;
                }
                self.store.issue = None;
                self.show(Dialog::Progress);
                self.submit(
                    Op::SetSettings {
                        settings: Box::new(value),
                    },
                    Purpose::SaveSettings,
                );
            }
            Err(e) => {
                self.settings.tab = match e {
                    Issue::Dns | Issue::SystemDns | Issue::DnsAnswer => Section::Dns,
                    Issue::Address => Section::Tun,
                    Issue::Tls => Section::Security,
                    Issue::Bypass | Issue::ProxyAuth | Issue::NoListener => Section::Network,
                    _ => Section::Core,
                };
                self.report(e);
            }
        }
    }

    fn general(&mut self, ui: &mut Ui) {
        let l = self.prefs.lang;
        let prefs = &mut self.prefs;
        header(ui, l.t("Оформление", "Appearance"));
        let open_appearance = c::surface(ui, |ui| {
            let mut mode = prefs.theme;
            options(
                ui,
                l.t("Тема", "Theme"),
                &mut mode,
                &[
                    (Appearance::System, l.t("Системная", "System")),
                    (Appearance::Light, l.t("Светлая", "Light")),
                    (Appearance::Dark, l.t("Тёмная", "Dark")),
                ],
            );
            if mode != prefs.theme {
                prefs.theme = mode;
                prefs.theme_preset = mode.preset_id().into();
            }
            c::rule(ui);
            options(
                ui,
                l.t("Язык", "Language"),
                &mut prefs.lang,
                &[(Lang::Ru, "Русский"), (Lang::En, "English")],
            );
            c::rule(ui);
            c::switch_line(
                ui,
                l.t("Уменьшить движение", "Reduce motion"),
                &mut prefs.reduce_motion,
            );
            c::rule(ui);
            c::action_row(
                ui,
                icon::PAINT_BRUSH,
                l.t(
                    "Все 14 тем, акценты и редактор",
                    "All 14 themes, accents & editor",
                ),
                "",
            )
            .clicked()
        });
        if open_appearance {
            self.settings.tab = Section::Appearance;
        }
        header(ui, l.t("Окно и клавиатура", "Window and keyboard"));
        let shortcuts = c::surface(ui, |ui| {
            ui.add_enabled_ui(self.shell.available(), |ui| {
                c::switch_line(
                    ui,
                    l.t("При закрытии сворачивать в трей", "Close window to tray"),
                    &mut prefs.close_to_tray,
                );
            });
            if !self.shell.available() {
                c::caption(
                    ui,
                    l.t(
                        "Значок трея недоступен. Закрытие окна завершит работу.",
                        "Tray unavailable. Closing the window quits the app.",
                    ),
                );
            }
            c::rule(ui);
            c::switch_line(
                ui,
                l.t("Запоминать сервер и маршрут", "Remember server and route"),
                &mut prefs.remember_selection,
            );
            if !prefs.remember_selection {
                prefs.selected = None;
                prefs.route = None;
            }
            c::rule(ui);
            ui.add_enabled_ui(cfg!(windows), |ui| {
                if c::switch_line(
                    ui,
                    l.t("Глобальные сочетания", "Global shortcuts"),
                    &mut prefs.hotkeys,
                ) && let Err(issue) = self.shell.keys(prefs.hotkeys)
                {
                    prefs.hotkeys = false;
                    self.store.issue = Some(issue);
                }
            });
            c::rule(ui);
            c::action_row(
                ui,
                icon::KEYBOARD,
                l.t("Сочетания клавиш", "Keyboard shortcuts"),
                "",
            )
            .clicked()
        });
        if shortcuts {
            self.show(Dialog::Shortcuts);
        }
        if self.backend.demo() {
            ui.add_space(6.);
            c::caption(ui, l.demo_detail());
        }
    }

    pub(super) fn shortcut_guide(&self, ui: &mut Ui) -> bool {
        let l = self.prefs.lang;
        if dialog_header(ui, l, l.t("Сочетания клавиш", "Keyboard shortcuts")) {
            return true;
        }
        ui.spacing_mut().item_spacing.y = 2.;
        c::field_label(ui, l.t("В окне", "In the window"));
        let modifier = if cfg!(target_os = "macos") {
            "Cmd"
        } else {
            "Ctrl"
        };
        for (key, label) in [
            ("1…6", l.t("Перейти к разделу", "Switch section")),
            (",", l.settings()),
            ("K", Action::Server.label(l)),
            ("E", l.exception()),
            ("F", l.t("Поиск в разделе", "Search this section")),
            ("A", l.t("Выделить все профили", "Select all profiles")),
            ("D", l.t("Создать копию профиля", "Duplicate profile")),
            (
                "N",
                l.t(
                    "Создать профиль, группу или маршрут",
                    "New profile, group or route",
                ),
            ),
            ("V", l.t("Импорт из буфера", "Import from clipboard")),
            ("U", l.t("Обновить подписки", "Refresh subscriptions")),
            ("S", l.t("Сохранить настройки ядра", "Save core settings")),
        ] {
            status(ui, label, &format!("{modifier}+{key}"));
        }
        status(
            ui,
            l.t("Подключиться или отключиться", "Connect or disconnect"),
            "Enter",
        );
        status(ui, l.t("Изменить профиль", "Edit profile"), "F2");
        status(
            ui,
            l.t("Удалить выбранные профили", "Delete selected profiles"),
            "Delete",
        );
        if cfg!(windows) {
            c::rule(ui);
            c::field_label(
                ui,
                l.t("Глобальные сочетания Windows", "Windows global shortcuts"),
            );
            for (key, action) in platform::SHORTCUTS {
                status(ui, action.label(l), key);
            }
        }
        false
    }
}

fn network(ui: &mut Ui, draft: &mut Draft, l: Lang, store: &Store, assets: &[dto::RuleSetInfo]) {
    header(ui, l.t("Локальный прокси", "Local proxy"));
    c::surface(ui, |ui| {
        let s = &mut draft.value;
        c::switch_line(ui, "HTTP / SOCKS    127.0.0.1", &mut s.mixed_enabled);
        if !s.mixed_enabled {
            c::caption(ui,l.t(
                "Для подключения потребуется TUN или локальный DNS. Системный прокси будет недоступен.",
                "Connections will require TUN or local DNS. System proxy will be unavailable.",
            ));
            return;
        }
        c::rule(ui);
        let mut auto = s.mixed_port == 0;
        if c::switch_line(
            ui,
            l.t("Выбирать порт автоматически", "Assign port automatically"),
            &mut auto,
        ) {
            s.mixed_port = if auto { 0 } else { 2080 };
        }
        if !auto {
            number(ui, l.t("Порт", "Port"), &mut s.mixed_port, 1, 65535, "");
        }
        c::rule(ui);
        let mut auth = s.mixed_auth.is_some();
        if c::switch_line(
            ui,
            l.t("Запрашивать логин и пароль", "Require authentication"),
            &mut auth,
        ) {
            s.mixed_auth = auth.then(|| dto::MixedAuth {
                username: Default::default(),
                password: Default::default(),
            });
            draft.reveal = false;
        }
        if let Some(auth) = &mut s.mixed_auth {
            ui.columns(2, |cols| {
                c::field(
                    &mut cols[0],
                    l.t("Логин", "Username"),
                    &mut auth.username.0,
                    "",
                    !draft.reveal,
                );
                c::field(
                    &mut cols[1],
                    l.t("Пароль", "Password"),
                    &mut auth.password.0,
                    "",
                    !draft.reveal,
                );
            });
            c::checkbox(
                ui,
                &mut draft.reveal,
                l.t("Показать данные доступа", "Show credentials"),
            );
        }
    });
    ui.add_space(6.);
    c::surface(ui, |ui| {
        let s = &mut draft.value;
        let mut choices = vec![(None, l.t("Не выбран", "None"))];
        choices.extend(
            store
                .profiles
                .iter()
                .filter(|p| p.protocol == "wireguard")
                .map(|p| (Some(p.id), p.name.as_str())),
        );
        select(
            ui,
            l.t("Профиль WARP", "WARP profile"),
            &mut s.warp,
            &choices,
        );
        if s.warp
            .is_some_and(|id| !choices.iter().any(|(v, _)| *v == Some(id)))
        {
            c::caption(
                ui,
                l.t(
                    "Выбранный профиль WireGuard недоступен.",
                    "Selected WireGuard profile unavailable.",
                ),
            );
        }
        let mut filters = vec![(None, l.t("Выкл.", "Off"))];
        filters.extend(
            assets
                .iter()
                .map(|a| (Some(a.file.as_str()), a.file.as_str())),
        );
        if let Some(current) = s.adblock.as_deref()
            && !assets.iter().any(|set| set.file == current)
        {
            filters.push((Some(current), current));
        }
        let mut file = s.adblock.as_deref();
        select(
            ui,
            l.t("Блокировка рекламы", "Ad blocking"),
            &mut file,
            &filters,
        );
        if file != s.adblock.as_deref() {
            s.adblock = file.map(str::to_owned);
        }
        if assets.is_empty() {
            c::caption(
                ui,
                l.t(
                    "В разделе «Ядро» можно установить файл SRS.",
                    "Install an SRS file under Core.",
                ),
            );
        }
    });
    header(
        ui,
        l.t("Исключения системного прокси", "System proxy exclusions"),
    );
    c::multi(
        ui,
        l.t(
            "Адреса и маски по одному в строке",
            "One host or pattern per line",
        ),
        &mut draft.bypass,
        6,
    );
    c::caption(ui,l.t("Windows пропускает эти адреса до применения правил маршрутизации. Для локальных имён используйте <local>.",
        "Windows skips these hosts before routing rules apply. Use <local> for local names."));
}

fn dns(ui: &mut Ui, dns: &mut dto::Dns, l: Lang) {
    use dto::DnsStrategy::*;
    header(ui, l.t("Серверы DNS", "DNS servers"));
    c::surface(ui, |ui| {
        c::input(
            ui,
            l.t("Для прямых подключений", "Direct connections"),
            &mut dns.direct,
            "local",
        );
        c::input(
            ui,
            l.t("Через прокси", "Proxied connections"),
            &mut dns.remote,
            "https://8.8.8.8/dns-query",
        );
        select(
            ui,
            l.t("Стратегия запросов", "Query strategy"),
            &mut dns.strategy,
            &[
                (Auto, l.t("Автоматически", "Automatic")),
                (PreferIpv4, l.t("Сначала IPv4", "Prefer IPv4")),
                (PreferIpv6, l.t("Сначала IPv6", "Prefer IPv6")),
                (Ipv4Only, l.t("Только IPv4", "IPv4 only")),
                (Ipv6Only, l.t("Только IPv6", "IPv6 only")),
            ],
        );
        select(
            ui,
            l.t("Сервер по умолчанию", "Default resolver"),
            &mut dns.final_server,
            &[
                (dto::DnsFinal::Direct, l.t("Прямой", "Direct")),
                (dto::DnsFinal::Remote, l.t("Через прокси", "Proxied")),
            ],
        );
        c::switch_line(
            ui,
            l.t("Учитывать правила маршрутизации", "Follow routing rules"),
            &mut dns.route_rules,
        );
        number(
            ui,
            l.t("Размер кэша, записей", "Cache entries"),
            &mut dns.cache_capacity,
            0,
            1_048_576,
            "",
        );
        c::switch_line(
            ui,
            l.t(
                "Сохранять записи после истечения TTL",
                "Keep cached records past TTL",
            ),
            &mut dns.disable_expire,
        );
    });
    header(ui, l.t("Обработка запросов", "Query handling"));
    c::surface(ui, |ui| {
        let mut enabled = dns.listen_port.is_some();
        if c::switch_line(
            ui,
            l.t(
                "Принимать локальные DNS-запросы",
                "Listen for local DNS requests",
            ),
            &mut enabled,
        ) {
            dns.listen_port = enabled.then_some(53);
        }
        if let Some(port) = &mut dns.listen_port {
            number(ui, l.t("Порт DNS", "DNS port"), port, 1, 65535, "");
        }
        c::caption(
            ui,
            l.t(
                "Для системного DNS нужны порт 53 и прямой сервер с IP-адресом вне loopback.",
                "System DNS requires port 53 and a direct server with a non-loopback IP address.",
            ),
        );
        c::rule(ui);
        c::switch_line(
            ui,
            l.t("Обратное сопоставление адресов", "Reverse address mapping"),
            &mut dns.reverse_mapping,
        );
        c::rule(ui);
        c::switch_line(ui, "FakeIP", &mut dns.fake_ip);
    });
}

fn tun(ui: &mut Ui, tun: &mut dto::Tun, l: Lang) {
    header(ui, l.t("Виртуальный интерфейс", "Virtual interface"));
    c::surface(ui, |ui| {
        c::input(
            ui,
            l.t("Адрес IPv4 с маской", "IPv4 address and prefix"),
            &mut tun.ipv4,
            "172.28.0.1/24",
        );
        let mut v6 = tun.ipv6.is_some();
        if c::switch_line(ui, "IPv6", &mut v6) {
            tun.ipv6 = v6.then(|| "fd00:1234::1/64".into());
        }
        if let Some(addr) = &mut tun.ipv6 {
            c::input(
                ui,
                l.t("Адрес IPv6 с маской", "IPv6 address and prefix"),
                addr,
                "fd00:1234::1/64",
            );
        }
        options(
            ui,
            l.t("Стек", "Stack"),
            &mut tun.stack,
            &[
                (dto::Stack::System, l.t("Системный", "System")),
                (dto::Stack::Gvisor, "gVisor"),
                (dto::Stack::Mixed, l.t("Смешанный", "Mixed")),
            ],
        );
        number(ui, "MTU", &mut tun.mtu, 1280, 9000, "");
    });
    header(ui, l.t("Правила TUN", "TUN routing"));
    c::surface(ui, |ui| {
        c::switch_line(
            ui,
            l.t("Строгая маршрутизация", "Strict routing"),
            &mut tun.strict,
        );
        c::rule(ui);
        c::switch_line(
            ui,
            l.t("Обходить частные сети", "Bypass private networks"),
            &mut tun.bypass_private,
        );
        c::rule(ui);
        c::switch_line(
            ui,
            l.t("Исключать прямые IP-маршруты", "Bypass direct IP routes"),
            &mut tun.bypass_direct,
        );
        if cfg!(target_os = "linux") {
            c::rule(ui);
            c::switch_line(
                ui,
                l.t("Автоперенаправление", "Auto redirect"),
                &mut tun.auto_redirect,
            );
        }
    });
    c::caption(ui,l.t("Для запуска TUN ядру нужны повышенные права и автоматический выбор сетевого интерфейса.",
        "TUN requires a privileged core and automatic interface detection."));
}

impl App {
    pub(super) fn mask_network_credentials(&mut self) {
        if let Some(draft) = &mut self.settings.draft {
            draft.reveal = false;
        }
    }
    fn security(&mut self, ui: &mut Ui) {
        let l = self.prefs.lang;
        let caps = &self.store.capabilities;
        header(
            ui,
            if self.backend.demo() {
                l.t("Доступ в деморежиме", "Simulated access")
            } else {
                l.t("Доступ к системе", "System access")
            },
        );
        c::surface(ui, |ui| {
            let unknown = l.t("Нет связи", "Unavailable");
            let available = self.store.link.ready();
            let yes = l.t("Да", "Yes");
            let no = l.t("Нет", "No");
            for (name, value) in [
                (
                    l.t("Защищённое хранилище", "Protected storage"),
                    caps.protected_storage,
                ),
                (
                    l.t("Повышенные права ядра", "Elevated core privileges"),
                    caps.privileged,
                ),
                (
                    l.t("Управление системным прокси", "System proxy control"),
                    caps.system_proxy,
                ),
                (
                    l.t("Управление системным DNS", "System DNS control"),
                    caps.system_dns,
                ),
            ] {
                status(
                    ui,
                    name,
                    if !available {
                        unknown
                    } else if value {
                        yes
                    } else {
                        no
                    },
                );
            }
        });
        if let Some(draft) = &mut self.settings.draft {
            header(ui, l.t("Сертификаты", "Certificates"));
            ui.add_enabled_ui(self.store.link.ready() && self.store.ready_settings, |ui| {
                c::surface(ui, |ui| {
                    c::switch_line(
                        ui,
                        l.t("Корневые сертификаты Mozilla", "Mozilla root certificates"),
                        &mut draft.value.mozilla_certs,
                    );
                    tls::controls(ui, l, &mut draft.value.tls);
                });
            });
        }
        header(ui, l.t("Ключи и буфер обмена", "Keys and clipboard"));
        c::surface(ui, |ui| {
            c::switch_line(
                ui,
                l.t(
                    "Удалять скопированные ключи через 30 секунд",
                    "Clear copied secrets after 30 seconds",
                ),
                &mut self.prefs.clipboard_timeout,
            );
            c::caption(ui,l.t("Клиент очищает буфер, только если текст не изменился. Историей буфера управляет система.",
                "The app clears only unchanged text. The system manages clipboard history."));
            c::rule(ui);
            ui.add_enabled_ui(self.store.link.ready(), |ui| {
                if c::action_row(
                    ui,
                    icon::KEY,
                    l.t("Одноразовые пароли", "One-time passwords"),
                    "OTP",
                )
                .clicked()
                {
                    self.otp_list();
                }
                c::rule(ui);
                ui.add_enabled_ui(!self.backend.demo(), |ui| {
                    if c::action_row(
                        ui,
                        icon::LOCK_KEY,
                        l.t("Создать пару ключей", "Generate key pair"),
                        "WireGuard",
                    )
                    .clicked()
                    {
                        self.fetch(Op::WireguardKeys {}, Purpose::Keys);
                    }
                });
            });
        });
        if self.backend.demo() {
            c::caption(
                ui,
                l.t(
                    "В деморежиме используйте только вымышленные данные.",
                    "Use fictitious credentials in demo mode.",
                ),
            );
        }
    }

    fn core_settings(&mut self, ui: &mut Ui) {
        let l = self.prefs.lang;
        if !self.settings.requested_migration && self.store.link.ready() {
            self.settings.requested_migration = true;
            self.store.queue(Op::Migration {}, Purpose::Migration);
        }
        let cap = &self.store.capabilities;
        header(ui, l.t("Состояние ядра", "Core status"));
        c::surface(ui, |ui| {
            let mode = if self.backend.demo() {
                l.demo()
            } else {
                l.t("Локальный процесс", "Local process")
            };
            status(
                ui,
                l.t("Источник", "Source"),
                &format!("{mode}   ·   IPC v{}", crate::core_client::VERSION),
            );
            let engine = match (cap.sing_box, cap.xray) {
                (true, true) => "sing-box, Xray",
                (true, false) => "sing-box",
                (false, true) => "Xray",
                _ => l.t("Не найдены", "Not found"),
            };
            status(ui, l.t("Доступные движки", "Engines"), engine);
            if let Some(index) = cap.default_interface {
                status(
                    ui,
                    l.t("Индекс интерфейса", "Interface index"),
                    &index.to_string(),
                );
            }
            if let Some(m) = &self.settings.migration {
                status(
                    ui,
                    l.t("Перенесено профилей", "Migrated profiles"),
                    &m.profiles.to_string(),
                );
                status(
                    ui,
                    l.t("Требуют проверки", "Quarantined records"),
                    &m.quarantined.to_string(),
                );
            }
            if let Some(mem) = self.store.stats.core_memory_bytes {
                status(ui, l.t("Память ядра", "Core memory"), &l.bytes(mem));
            }
            if let Some(mem) = self.store.stats.memory_bytes {
                status(ui, l.t("Память движка", "Engine memory"), &l.bytes(mem));
            }
        });
        ui.add_space(6.);
        ui.add_enabled_ui(self.store.link.ready(), |ui| {
            c::surface(ui, |ui| {
                if c::action_row(
                    ui,
                    icon::ARCHIVE,
                    l.t("Резервные копии", "Backups"),
                    l.t("Создание и восстановление", "Create and restore"),
                )
                .clicked()
                {
                    self.fetch(Op::Backups {}, Purpose::Backups);
                }
                c::rule(ui);
                if c::action_row(
                    ui,
                    icon::STACK,
                    l.t("Наборы правил", "Rule sets"),
                    l.t("Файлы SRS", "SRS files"),
                )
                .clicked()
                {
                    self.show_assets();
                }
                if self.settings.migration.is_some() {
                    c::rule(ui);
                    if c::action_row(
                        ui,
                        icon::FILES,
                        l.t("Архив переноса", "Migration archive"),
                        l.t("Исходные записи", "Original records"),
                    )
                    .clicked()
                    {
                        self.show_archive(0);
                    }
                }
            });
        });
        let Some(draft) = &mut self.settings.draft else {
            return;
        };
        let s = &mut draft.value;
        ui.add_enabled_ui(self.store.link.ready() && self.store.ready_settings, |ui| {
            header(ui, l.t("Подписки и проверки", "Subscriptions and tests"));
            c::surface(ui, |ui| {
                let mut refresh = s.refresh_minutes != 0;
                if c::switch_line(
                    ui,
                    l.t("Обновлять подписки по расписанию", "Scheduled refresh"),
                    &mut refresh,
                ) {
                    s.refresh_minutes = if refresh { 360 } else { 0 };
                }
                if refresh {
                    number(
                        ui,
                        l.t("Интервал обновления", "Refresh interval"),
                        &mut s.refresh_minutes,
                        30,
                        43200,
                        l.t(" мин", " min"),
                    );
                }
                let mut routes = s.route_refresh_minutes != 0;
                if c::switch_line(
                    ui,
                    l.t("Обновлять удалённые маршруты", "Refresh remote routes"),
                    &mut routes,
                ) {
                    s.route_refresh_minutes = if routes { 360 } else { 0 };
                }
                if routes {
                    number(
                        ui,
                        l.t("Интервал для маршрутов", "Route refresh interval"),
                        &mut s.route_refresh_minutes,
                        30,
                        43200,
                        l.t(" мин", " min"),
                    );
                }
                c::input(
                    ui,
                    l.t("URL для проверки", "Test URL"),
                    &mut s.test_url,
                    "https://",
                );
                number(
                    ui,
                    l.t("Время ожидания", "Timeout"),
                    &mut s.test_timeout_ms,
                    250,
                    60_000,
                    l.t(" мс", " ms"),
                );
                number(
                    ui,
                    l.t("Параллельные проверки", "Concurrent tests"),
                    &mut s.test_concurrency,
                    1,
                    16,
                    "",
                );
            });
            header(ui, l.t("Синхронизация времени", "Time synchronization"));
            c::surface(ui, |ui| {
                let mut enabled = s.ntp.is_some();
                if c::switch_line(ui, "NTP", &mut enabled) {
                    s.ntp = enabled.then(|| dto::Ntp {
                        server: String::new(),
                        port: 123,
                        interval_secs: 1800,
                        via_proxy: false,
                    });
                }
                if let Some(ntp) = &mut s.ntp {
                    c::input(
                        ui,
                        l.t("Сервер времени", "Time server"),
                        &mut ntp.server,
                        "time.example.org",
                    );
                    number(ui, l.t("Порт", "Port"), &mut ntp.port, 1, 65535, "");
                    number(
                        ui,
                        l.t("Интервал", "Interval"),
                        &mut ntp.interval_secs,
                        60,
                        86400,
                        l.t(" с", " s"),
                    );
                    c::switch_line(ui, l.t("Через прокси", "Via proxy"), &mut ntp.via_proxy);
                }
            });
            header(ui, l.t("Статистика и журнал", "Statistics and log"));
            c::surface(ui, |ui| {
                c::switch_line(
                    ui,
                    l.t("Собирать статистику трафика", "Collect traffic statistics"),
                    &mut s.stats,
                );
                number(
                    ui,
                    l.t("Хранить статистику, дней", "Retention in days"),
                    &mut s.retention_days,
                    1,
                    3650,
                    "",
                );
                let old = self.prefs.log_limit;
                number(
                    ui,
                    l.t("Строк в журнале", "Log lines"),
                    &mut self.prefs.log_limit,
                    200,
                    10_000,
                    "",
                );
                if old != self.prefs.log_limit {
                    self.log.set_limit(self.prefs.log_limit);
                }
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn draft_has_no_side_effects_before_commit() {
        let settings = Settings::default();
        let mut draft = Draft::new(&settings);
        assert!(!draft.changed());
        draft.bypass = "<local>; example.org\n*.example.net".into();
        assert!(draft.changed());
        assert_eq!(
            draft.build(false).unwrap().bypass,
            ["<local>", "example.org", "*.example.net"]
        );
        draft.bypass = "https://example.org/test?private".into();
        assert_eq!(draft.build(false), Err(Issue::Bypass));
        assert_eq!(settings, Settings::default());
    }
}
