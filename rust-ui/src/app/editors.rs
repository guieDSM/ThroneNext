use super::*;
use crate::forms::{GroupForm, PROTOCOLS, ProfileForm};

impl App {
    pub(super) fn group_combo(&self, ui: &mut Ui, group: &mut Id) {
        c::field_label(ui, self.prefs.lang.group());
        let choices = self
            .store
            .groups
            .iter()
            .map(|g| (g.id, g.name.as_str()))
            .collect::<Vec<_>>();
        c::combo(ui, "group", group, &choices, ui.available_width());
    }
    pub(super) fn profile_editor(&mut self, ui: &mut Ui, form: &mut ProfileForm) -> bool {
        let l = self.prefs.lang;
        let title = if form.id.is_some() {
            l.t("Изменить профиль", "Edit profile")
        } else {
            l.t("Новый профиль", "New profile")
        };
        if dialog_header(ui, l, title) {
            return true;
        }
        ui.columns(2, |cols| {
            c::input(
                &mut cols[0],
                l.name(),
                &mut form.name,
                l.t("Название сервера", "Server name"),
            );
            self.group_combo(&mut cols[1], &mut form.group);
        });
        let old = form.kind;
        c::line(ui, 38., |ui| {
            ui.label(l.t("Протокол", "Protocol"));
            ui.add_enabled_ui(form.id.is_none(), |ui| {
                const N: usize = PROTOCOLS.len();
                let choices: [_; N] = std::array::from_fn(|i| {
                    let (kind, name) = PROTOCOLS[i];
                    (
                        kind,
                        match kind {
                            dto::Protocol::Chain => l.t("Цепочка", name),
                            dto::Protocol::Autoselector => l.t("Автовыбор", name),
                            _ => name,
                        },
                    )
                });
                if c::combo(ui, "protocol", &mut form.kind, &choices, 158.) && old != form.kind {
                    let mut fresh = ProfileForm::new(form.group, form.kind);
                    fresh.name = std::mem::take(&mut form.name);
                    fresh.server = std::mem::take(&mut form.server);
                    *form = fresh;
                }
            });
            if form.has_fields() {
                c::trailing(ui, |ui| {
                    if c::quiet(
                        ui,
                        if form.detailed {
                            l.t("Поля", "Fields")
                        } else {
                            l.t("Открыть JSON", "Edit JSON")
                        },
                    )
                    .clicked()
                    {
                        self.dialog_issue = form.switch_view().err();
                    }
                });
            }
        });
        if form.detailed {
            c::switch_line(
                ui,
                l.t(
                    "Показывать конфигурацию с ключами",
                    "Show configuration including credentials",
                ),
                &mut form.reveal,
            );
            if form.reveal {
                c::multi(
                    ui,
                    l.t("Параметры протокола", "Protocol settings"),
                    &mut form.raw.0,
                    11,
                );
            }
        } else if let Some(composite) = &mut form.composite {
            match composite {
                crate::forms::Composite::Chain(ids) => self.chain_editor(ui, form.id, ids),
                crate::forms::Composite::Selector(options) => {
                    self.selector_editor(ui, options, &mut form.reveal)
                }
            }
        } else {
            ui.columns(2, |cols| {
                c::input(
                    &mut cols[0],
                    l.t("Адрес", "Host"),
                    &mut form.server,
                    "example.org",
                );
                c::input(&mut cols[1], l.t("Порт", "Port"), &mut form.port, "443");
            });
            if form.kind == dto::Protocol::Shadowsocks {
                c::input(
                    ui,
                    l.t("Метод шифрования", "Cipher"),
                    &mut form.method,
                    "aes-256-gcm",
                );
            }
            if form.has_user() || form.has_uuid() {
                let uuid = form.has_uuid();
                ui.columns(2, |cols| {
                    if uuid {
                        c::field(&mut cols[0], "UUID", &mut form.uuid.0, "", !form.reveal);
                    } else {
                        c::field(
                            &mut cols[0],
                            l.t("Пользователь", "Username"),
                            &mut form.username.0,
                            "",
                            !form.reveal,
                        );
                    }
                    if form.has_password() {
                        c::field(
                            &mut cols[1],
                            l.t("Пароль", "Password"),
                            &mut form.password.0,
                            "",
                            !form.reveal,
                        );
                    }
                });
            } else if form.has_password() {
                c::field(
                    ui,
                    l.t("Пароль", "Password"),
                    &mut form.password.0,
                    "",
                    !form.reveal,
                );
            }
            if form.has_user() || form.has_password() || form.has_uuid() {
                c::checkbox(
                    ui,
                    &mut form.reveal,
                    l.t("Показать данные доступа", "Show credentials"),
                );
            }
            if form.has_tls() {
                c::switch_line(ui, "TLS", &mut form.tls);
                if form.tls {
                    c::input(
                        ui,
                        l.t("Имя сервера (SNI)", "Server name (SNI)"),
                        &mut form.sni,
                        "example.org",
                    );
                }
            }
        }
        match dialog_buttons(ui, l, l.save(), !form.name.trim().is_empty(), false) {
            Decision::Cancel => true,
            Decision::Submit => {
                match form.build() {
                    Ok(profile) => self.submit(
                        Op::SaveProfile {
                            id: form.id,
                            group_id: form.group,
                            profile,
                        },
                        Purpose::SaveProfile,
                    ),
                    Err(e) => self.dialog_issue = Some(e),
                }
                false
            }
            _ => false,
        }
    }
    pub(super) fn group_editor(&mut self, ui: &mut Ui, form: &mut GroupForm) -> bool {
        let l = self.prefs.lang;
        let title = match (form.id, form.group.subscription.is_some()) {
            (None, true) => l.t("Новая подписка", "New subscription"),
            (None, false) => l.t("Новая группа", "New group"),
            (_, true) => l.t("Изменить подписку", "Edit subscription"),
            _ => l.t("Изменить группу", "Edit group"),
        };
        if dialog_header(ui, l, title) {
            return true;
        }
        c::input(
            ui,
            l.name(),
            &mut form.group.name,
            l.t("Название группы", "Group name"),
        );
        let mut subscribed = form.group.subscription.is_some();
        if c::switch_line(
            ui,
            l.t("Обновлять по ссылке", "Update from URL"),
            &mut subscribed,
        ) {
            form.group.subscription = subscribed.then(dto::Secret::default);
            if !subscribed {
                form.group.hwid = None;
            }
        }
        if let Some(url) = &mut form.group.subscription {
            c::field(
                ui,
                l.t("Адрес подписки", "Subscription URL"),
                &mut url.0,
                "https://",
                !form.reveal,
            );
            c::checkbox(
                ui,
                &mut form.reveal,
                l.t("Показать адрес и идентификатор", "Show URL and device ID"),
            );
            let mut periodic = !form.group.skip_auto_update;
            if c::switch_line(
                ui,
                l.t("Обновлять автоматически", "Automatic refresh"),
                &mut periodic,
            ) {
                form.group.skip_auto_update = !periodic;
            }
            if periodic && self.store.settings.refresh_minutes == 0 {
                c::caption(
                    ui,
                    l.t(
                        "Расписание выключено в настройках ядра.",
                        "Scheduled refresh is off in Core settings.",
                    ),
                );
            } else if periodic {
                c::caption(
                    ui,
                    format!(
                        "{} {} {}",
                        l.t("Интервал", "Interval"),
                        self.store.settings.refresh_minutes,
                        l.t("мин", "min")
                    ),
                );
            }
        }
        c::switch_line(ui, l.t("В архиве", "Archived"), &mut form.group.archived);
        if subscribed && !form.group.archived {
            c::checkbox(
                ui,
                &mut form.refresh_after_save,
                l.t("Обновить подписку после сохранения", "Refresh after saving"),
            );
        }
        if c::button(
            ui,
            l.t("Дополнительно", "Advanced"),
            if form.advanced {
                icon::CARET_UP
            } else {
                icon::CARET_DOWN
            },
            c::Kind::Quiet,
        )
        .clicked()
        {
            form.advanced = !form.advanced;
        }
        if form.advanced {
            c::switch_line(
                ui,
                l.t(
                    "Удалять недоступные после URL-теста",
                    "Remove unavailable after URL test",
                ),
                &mut form.group.auto_clear_unavailable,
            );
            if form.group.auto_clear_unavailable {
                c::caption(ui,l.t(
                    "После проверки ядро удалит недоступные профили без зависимостей, если в этой группе ответил хотя бы один сервер.",
                    "The core removes failed profiles without dependencies if at least one tested server in this group responds.",
                ));
            }
            let mut choices = vec![(None, l.t("Без профиля", "None"))];
            choices.extend(
                self.store
                    .profiles
                    .iter()
                    .map(|p| (Some(p.id), p.name.as_str())),
            );
            ui.columns(2, |cols| {
                c::field_label(&mut cols[0], l.t("Входной профиль", "Front profile"));
                let w = cols[0].available_width();
                c::combo(&mut cols[0], "front", &mut form.group.front, &choices, w);
                c::field_label(&mut cols[1], l.t("Выходной профиль", "Landing profile"));
                c::combo(
                    &mut cols[1],
                    "landing",
                    &mut form.group.landing,
                    &choices,
                    w,
                );
            });
            if subscribed {
                let mut enabled = form.group.hwid.is_some();
                if c::switch_line(ui, l.t("Передавать HWID", "Send HWID"), &mut enabled) {
                    form.group.hwid = enabled.then(dto::Secret::default);
                }
                if let Some(hwid) = &mut form.group.hwid {
                    c::field(
                        ui,
                        l.t("Идентификатор устройства", "Device identifier"),
                        &mut hwid.0,
                        "",
                        !form.reveal,
                    );
                }
            }
        }
        match dialog_buttons(ui, l, l.save(), !form.group.name.trim().is_empty(), false) {
            Decision::Cancel => true,
            Decision::Submit => {
                match form.build() {
                    Ok(group) => {
                        let refresh = form.refresh_after_save
                            && group.subscription.is_some()
                            && !group.archived;
                        self.submit(
                            Op::SaveGroup { id: form.id, group },
                            if refresh {
                                Purpose::SaveSubscription
                            } else {
                                Purpose::SaveGroup
                            },
                        )
                    }
                    Err(e) => self.dialog_issue = Some(e),
                }
                false
            }
            _ => false,
        }
    }
    pub(super) fn move_editor(
        &mut self,
        ui: &mut Ui,
        ids: &[Id],
        group: &mut Id,
        copy: bool,
    ) -> bool {
        let l = self.prefs.lang;
        let (title, button) = if copy {
            (
                l.t("Копировать профили", "Copy profiles"),
                l.t("Копировать", "Copy"),
            )
        } else {
            (
                l.t("Переместить профили", "Move profiles"),
                l.t("Переместить", "Move"),
            )
        };
        if dialog_header(ui, l, title) {
            return true;
        }
        c::secondary(ui, l.profiles(ids.len()));
        self.group_combo(ui, group);
        let different = copy
            || ids
                .iter()
                .any(|id| self.store.profile(*id).is_some_and(|p| p.group != *group));
        match dialog_buttons(ui, l, button, different, false) {
            Decision::Cancel => true,
            Decision::Submit if copy => {
                self.submit(
                    Op::CopyProfiles {
                        ids: ids.to_vec(),
                        group_id: *group,
                    },
                    Purpose::SaveProfile,
                );
                false
            }
            Decision::Submit => {
                self.submit(
                    Op::MoveProfiles {
                        ids: ids.to_vec(),
                        group_id: *group,
                    },
                    Purpose::Mutate,
                );
                false
            }
            _ => false,
        }
    }
    pub(super) fn test_editor(
        &mut self,
        ui: &mut Ui,
        ids: &[Id],
        kind: &mut dto::TestKind,
    ) -> bool {
        use dto::TestKind::*;
        let l = self.prefs.lang;
        if dialog_header(ui, l, l.t("Проверить профили", "Test profiles")) {
            return true;
        }
        c::secondary(ui, l.profiles(ids.len()));
        c::field_label(ui, l.t("Тип проверки", "Test type"));
        c::combo(
            ui,
            "test_kind",
            kind,
            &[
                (Tcp, l.t("Задержка TCP", "TCP latency")),
                (Url, l.t("Время ответа по URL", "URL latency")),
                (Download, l.t("Скорость загрузки", "Download speed")),
                (Upload, l.t("Скорость отдачи", "Upload speed")),
                (ExitIp, l.t("Внешний IP", "Exit IP")),
            ],
            ui.available_width(),
        );
        if matches!(kind, Download | Upload) {
            c::caption(
                ui,
                l.t(
                    "Проверка скорости расходует трафик.",
                    "Speed tests use data.",
                ),
            );
        }
        if *kind == Url
            && let Ok(url) = url::Url::parse(&self.store.settings.test_url)
        {
            c::caption(ui, url.host_str().unwrap_or_default());
        }
        match dialog_buttons(
            ui,
            l,
            l.t("Запустить", "Run test"),
            self.store.jobs.is_empty() && !self.store.pending(Purpose::Test),
            false,
        ) {
            Decision::Cancel => true,
            Decision::Submit => {
                self.store.test_results.clear();
                self.store.queue(
                    Op::Test {
                        ids: ids.to_vec(),
                        kind: *kind,
                        url: None,
                    },
                    Purpose::Test,
                );
                self.open_tests();
                true
            }
            _ => false,
        }
    }
}
