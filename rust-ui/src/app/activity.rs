use super::*;
use crate::journal::LogFilter;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tab {
    #[default]
    Logs,
    Connections,
    History,
    Tests,
}

#[derive(Default)]
pub(super) struct Activity {
    pub tab: Tab,
    filter: LogFilter,
    frozen: Option<Journal>,
    pub focus: bool,
    query: String,
    version: u64,
    matches: Vec<usize>,
    paused: bool,
    pub history: Vec<dto::Bucket>,
    history_profile: Option<Id>,
    app_name: String,
    days: u8,
    results: Vec<Id>,
}

impl Activity {
    pub fn live_connections(&self) -> bool {
        self.tab == Tab::Connections && !self.paused
    }
}
impl App {
    pub(super) fn preview_history(&mut self) {
        self.activity.tab = Tab::History;
        self.activity.history_profile = self.store.link.current();
        self.activity.days = 1;
        self.load_history();
    }
    pub(super) fn open_tests(&mut self) {
        self.go(Page::Activity);
        self.activity.tab = Tab::Tests;
        self.activity.results.clear();
    }
    pub(super) fn activity_view(&mut self, ui: &mut Ui) {
        let l = self.prefs.lang;
        c::line(ui, 40., |ui| {
            c::title(ui, Page::Activity.name(l));
            if !self.store.jobs.is_empty() {
                c::trailing(ui, |ui| {
                    if c::plain(ui, l.t("Остановить задачи", "Cancel jobs"), icon::STOP).clicked()
                    {
                        for job_id in self.store.jobs.clone() {
                            self.store.queue(Op::Cancel { job_id }, Purpose::Cancel);
                        }
                    }
                });
            }
        });
        ui.add_space(9.);
        let before = self.activity.tab;
        c::line(ui, 36., |ui| {
            for (tab, label) in [
                (Tab::Logs, l.t("Журнал", "Log")),
                (Tab::Connections, l.t("Соединения", "Connections")),
                (Tab::History, l.t("Трафик", "Traffic")),
                (Tab::Tests, l.t("Проверки", "Tests")),
            ] {
                c::choice(ui, &mut self.activity.tab, tab, label);
            }
        });
        if before != self.activity.tab {
            self.next_tick = Instant::now();
            if self.activity.tab == Tab::History {
                self.activity.days = 1;
                self.activity.history_profile = self.store.link.current();
                self.load_history();
            }
        }
        ui.add_space(8.);
        match self.activity.tab {
            Tab::Logs => self.logs(ui),
            Tab::Connections => self.connections(ui),
            Tab::Tests => self.tests(ui),
            Tab::History => self.history(ui),
        }
    }
    fn logs(&mut self, ui: &mut Ui) {
        let l = self.prefs.lang;
        let p = Palette::get(ui);
        let active = self.activity.frozen.is_some();
        let filter = &mut self.activity.filter;
        let mut changed = false;
        let mut toggle = false;
        let mut clear = false;
        let mut copy = false;
        let mut save = false;
        c::line(ui, 36., |ui| {
            let width = ui.available_width();
            changed |= c::search(
                ui,
                &mut filter.text,
                l.t("Найти в журнале", "Find in log"),
                (width - 310.).max(154.),
                &mut self.activity.focus,
            )
            .changed();
            changed |= c::combo(
                ui,
                "level",
                &mut filter.level,
                &[
                    (None, l.t("Все уровни", "Any level")),
                    (Some(Level::Error), l.t("Ошибки", "Errors")),
                    (Some(Level::Warn), l.t("Предупреждения", "Warnings")),
                    (Some(Level::Info), l.t("Сведения", "Info")),
                ],
                137.,
            );
            c::trailing(ui, |ui| {
                clear = c::tool(ui, icon::BROOM, l.t("Очистить журнал", "Clear log")).clicked();
                save = c::tool(
                    ui,
                    icon::FILE_ARROW_DOWN,
                    l.t("Сохранить журнал", "Save log"),
                )
                .clicked();
                copy = c::tool(
                    ui,
                    icon::COPY,
                    l.t("Скопировать видимые записи", "Copy filtered log"),
                )
                .clicked();
                toggle = c::tool(
                    ui,
                    if active { icon::PLAY } else { icon::PAUSE },
                    if active {
                        l.t("Продолжить", "Resume")
                    } else {
                        l.t("Приостановить показ", "Pause display")
                    },
                )
                .clicked();
            });
        });
        c::line(ui, 32., |ui| {
            let label = ui.label(l.t("Исключить", "Exclude"));
            changed |= ui
                .add(egui::TextEdit::singleline(&mut filter.exclude).desired_width(174.))
                .labelled_by(label.id)
                .changed();
            c::trailing(ui, |ui| {
                let log = self.activity.frozen.as_ref().unwrap_or(&self.log);
                c::caption(ui, format!("{} / {}   ·   UTC", log.len(), log.total()));
                if active {
                    ui.colored_label(p.warning, l.t("Пауза", "Paused"));
                }
            });
        });
        if clear {
            self.log.clear();
            self.activity.frozen = None;
        }
        if changed {
            self.log.filter(filter);
            if let Some(log) = &mut self.activity.frozen {
                log.filter(filter);
            }
        }
        if toggle {
            self.activity.frozen = if active { None } else { Some(self.log.clone()) };
        }
        let log = self.activity.frozen.as_ref().unwrap_or(&self.log);
        if log.is_empty() {
            let empty = log.total() == 0;
            c::empty(
                ui,
                icon::SCROLL,
                if empty {
                    l.t("Журнал пуст", "Log is empty")
                } else {
                    l.t("Нет совпадений", "No matches")
                },
                if empty {
                    l.t("Здесь появятся события ядра.", "Core events appear here.")
                } else {
                    l.t("Измените фильтр журнала.", "Change the log filter.")
                },
            );
            return;
        }
        c::rule(ui);
        let mut text = copy.then(|| log.export());
        let file = save.then(|| log.export());
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .id_salt("journal")
            .stick_to_bottom(!active)
            .show_rows(ui, 24., log.len(), |ui, range| {
                for n in range {
                    let Some(e) = log.get(n) else {
                        continue;
                    };
                    let (rect, r) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 24.), Sense::click());
                    let (color, level) = match e.level {
                        Level::Error => (p.error, l.t("Ошибка", "Error")),
                        Level::Warn => (p.warning, l.t("Внимание", "Warning")),
                        Level::Info => (p.tint, l.t("Инфо", "Info")),
                        Level::Debug => (p.subtle, l.t("Отладка", "Debug")),
                    };
                    c::row_background(ui, &r, false);
                    c::clipped(
                        ui,
                        c::column(rect, 5., 69.),
                        &i18n::timestamp(e.time),
                        FontId::monospace(13.),
                        p.subtle,
                        Align::LEFT,
                    );
                    c::clipped(
                        ui,
                        c::column(rect, 82., 85.),
                        level,
                        medium(size::CAPTION),
                        color,
                        Align::LEFT,
                    );
                    let cut = c::clipped(
                        ui,
                        c::column(rect, 166., rect.width() - 174.),
                        &e.message,
                        FontId::monospace(13.),
                        p.text,
                        Align::LEFT,
                    );
                    r.widget_info(|| {
                        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &e.message)
                    });
                    if r.clicked() {
                        text = Some(e.message.clone());
                    }
                    if cut {
                        r.on_hover_text(&e.message);
                    } else {
                        r.on_hover_text(l.t("Скопировать строку", "Copy line"));
                    }
                }
            });
        if let Some(text) = text {
            self.copy(&text, false);
        }
        if let Some(text) = file {
            self.file(
                ui.ctx(),
                FileJob::Save {
                    filename: "throne.log",
                    data: dto::Secret(text),
                },
            );
        }
    }

    fn tests(&mut self, ui: &mut Ui) {
        let l = self.prefs.lang;
        let p = Palette::get(ui);
        let count = self.store.test_results.len();
        if count == 0 {
            let busy = !self.store.jobs.is_empty() || self.store.pending(Purpose::Test);
            c::empty(
                ui,
                icon::PULSE,
                if busy {
                    l.t("Идёт проверка…", "Testing…")
                } else {
                    l.t("Нет результатов", "No results")
                },
                l.t(
                    "Выберите профили и запустите проверку.",
                    "Select profiles and run a test.",
                ),
            );
            if !busy {
                ui.vertical_centered(|ui| {
                    if c::plain(ui, Page::Profiles.name(l), icon::STACK).clicked() {
                        self.go(Page::Profiles);
                    }
                });
            }
            return;
        }
        if self.activity.results.len() != count {
            self.activity.results = self.store.test_results.keys().copied().collect();
        }
        c::secondary(ui, l.profiles(count));
        c::rule(ui);
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .id_salt("tests")
            .show_rows(ui, layout::ROW, count, |ui, range| {
                for n in range {
                    let id = self.activity.results[n];
                    let Some(result) = self.store.test_results.get(&id) else {
                        continue;
                    };
                    let profile = self.store.profile(id);
                    let name = profile.map(|p| p.name.as_str()).unwrap_or_default();
                    let (rect, _) = ui.allocate_exact_size(
                        vec2(ui.available_width(), layout::ROW),
                        Sense::hover(),
                    );
                    let summary = if let Some(e) = result.error {
                        l.error(e.into()).to_string()
                    } else if let Some(ip) = &result.exit_ip {
                        format!("{}  {ip}", result.country.as_deref().unwrap_or_default())
                    } else if result.bytes.down > 0 || result.bytes.up > 0 {
                        let rate = |bytes: u64| {
                            l.speed(
                                bytes
                                    .saturating_mul(1000)
                                    .checked_div(result.elapsed_ms)
                                    .unwrap_or_default(),
                            )
                        };
                        format!(
                            "↓ {}     ↑ {}",
                            rate(result.bytes.down),
                            rate(result.bytes.up)
                        )
                    } else {
                        l.latency(result.latency_ms, false)
                    };
                    let w = rect.width() * 0.45;
                    c::pair(
                        ui,
                        c::column(rect, 0., w - 12.),
                        name,
                        &profile.map(|p| p.endpoint()).unwrap_or_default(),
                        false,
                    );
                    c::clipped(
                        ui,
                        c::column(rect, w, rect.width() - w - 8.),
                        &summary,
                        medium(size::BODY),
                        if result.error.is_some() {
                            p.error
                        } else {
                            p.text
                        },
                        Align::RIGHT,
                    );
                }
            });
    }
}

impl App {
    fn connections(&mut self, ui: &mut Ui) {
        let l = self.prefs.lang;
        let p = Palette::get(ui);
        let a = &mut self.activity;
        let mut changed = false;
        c::line(ui, 34., |ui| {
            let width = ui.available_width();
            changed = c::search(
                ui,
                &mut a.query,
                l.t("Домен, процесс или адрес", "Domain, process or address"),
                width - 185.,
                &mut a.focus,
            )
            .changed();
            c::trailing(ui, |ui| {
                if c::tool(
                    ui,
                    if a.paused { icon::PLAY } else { icon::PAUSE },
                    if a.paused {
                        l.t("Продолжить", "Resume")
                    } else {
                        l.t("Пауза", "Pause")
                    },
                )
                .clicked()
                {
                    a.paused = !a.paused;
                    self.next_tick = Instant::now();
                }
                c::caption(
                    ui,
                    format!(
                        "{}   {}",
                        l.t("Соединений", "Connections"),
                        self.store.connections.len()
                    ),
                );
            });
        });
        if changed || a.version != self.store.connection_version {
            a.version = self.store.connection_version;
            let q = a.query.trim().to_lowercase();
            a.matches = self
                .store
                .connections
                .iter()
                .enumerate()
                .filter(|(_, v)| {
                    q.is_empty()
                        || [&v.network, &v.destination, &v.domain, &v.process]
                            .iter()
                            .any(|s| s.to_lowercase().contains(&q))
                })
                .map(|(i, _)| i)
                .collect();
        }
        if !self.store.link.running() || a.matches.is_empty() {
            c::empty(
                ui,
                icon::NETWORK,
                l.t("Нет соединений", "No connections"),
                if self.store.link.running() {
                    l.t(
                        "Здесь появятся активные запросы.",
                        "Active requests appear here.",
                    )
                } else {
                    l.t("Подключитесь к серверу.", "Connect to a server.")
                },
            );
            return;
        }
        ui.add_space(6.);
        c::rule(ui);
        let mut exception = None;
        let mut app = None;
        let mut copy = None;
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .id_salt("connections")
            .show_rows(ui, layout::ROW, a.matches.len(), |ui, range| {
                for n in range {
                    let Some(conn) = self.store.connections.get(a.matches[n]) else {
                        continue;
                    };
                    let title = if conn.domain.is_empty() {
                        &conn.destination
                    } else {
                        &conn.domain
                    };
                    let process = conn.process.rsplit(['\\', '/']).next().unwrap_or_default();
                    let description =
                        format!("{}   ·   {}", conn.network.to_uppercase(), conn.destination);
                    let chain = conn.chain.join(" → ");
                    let stats = format!(
                        "↓ {}   ↑ {}",
                        l.bytes(conn.bytes.down),
                        l.bytes(conn.bytes.up)
                    );
                    ui.push_id(&conn.id, |ui| {
                        c::line(ui, layout::ROW, |ui| {
                            let w = ui.available_width() - 44.;
                            let (rect, r) =
                                ui.allocate_exact_size(vec2(w, layout::ROW), Sense::hover());
                            let cut = c::pair(
                                ui,
                                c::column(rect, 0., w * 0.42 - 6.),
                                title,
                                &description,
                                false,
                            );
                            let cut = c::pair(
                                ui,
                                c::column(rect, w * 0.42, w * 0.29 - 6.),
                                process,
                                &chain,
                                false,
                            ) || cut;
                            let cut = c::clipped(
                                ui,
                                c::column(rect, w * 0.71, w * 0.29),
                                &stats,
                                body(size::CAPTION),
                                p.subtle,
                                Align::RIGHT,
                            ) || cut;
                            if cut {
                                r.on_hover_text(format!(
                                    "{title}\n{description}\n{}\n{chain}\n{stats}",
                                    conn.process
                                ));
                            }
                            let more = c::tool(ui, icon::DOTS_THREE, l.t("Действия", "Actions"));
                            egui::Popup::menu(&more).show(|ui| {
                                if !conn.domain.is_empty() && ui.button(l.exception()).clicked() {
                                    exception = Some(conn.domain.clone());
                                    ui.close();
                                }
                                if !conn.process.is_empty() {
                                    if ui
                                        .button(l.t("Исключить приложение", "Exclude application"))
                                        .clicked()
                                    {
                                        exception = Some(conn.process.clone());
                                        ui.close();
                                    }
                                    if ui
                                        .button(l.t("Трафик приложения", "Application traffic"))
                                        .clicked()
                                    {
                                        app = Some(conn.process.clone());
                                        ui.close();
                                    }
                                }
                                if ui
                                    .button(l.t("Скопировать адрес", "Copy destination"))
                                    .clicked()
                                {
                                    copy = Some(title.clone());
                                    ui.close();
                                }
                            });
                        });
                    });
                }
            });
        if let Some(name) = app {
            a.app_name = name;
            a.tab = Tab::History;
            a.days = 1;
            self.load_history();
        }
        if let Some(target) = exception {
            self.exception(None, Some(target));
        }
        if let Some(text) = copy {
            self.copy(&text, false);
        }
    }

    fn load_history(&mut self) {
        if self.store.pending(Purpose::History) || !self.store.link.ready() {
            return;
        }
        let a = &mut self.activity;
        a.history.clear();
        let subject = if !a.app_name.trim().is_empty() {
            dto::Subject::App(a.app_name.trim().into())
        } else if let Some(id) = a.history_profile {
            dto::Subject::Profile(id)
        } else {
            return;
        };
        let until = dto::now();
        let from = until - i64::from(a.days.max(1)) * 86400;
        self.store.queue(
            Op::History {
                subject,
                from,
                until,
            },
            Purpose::History,
        );
    }

    fn history(&mut self, ui: &mut Ui) {
        let l = self.prefs.lang;
        let p = Palette::get(ui);
        let pending = self.store.pending(Purpose::History);
        let a = &mut self.activity;
        let mut load = false;
        ui.add_enabled_ui(!pending, |ui| {
            c::line(ui, 36., |ui| {
                if a.app_name.is_empty() {
                    let items = self
                        .store
                        .profiles
                        .iter()
                        .map(|p| (Some(p.id), p.name.as_str()))
                        .collect::<Vec<_>>();
                    load |= c::combo(
                        ui,
                        "subject",
                        &mut a.history_profile,
                        &items,
                        (ui.available_width() - 286.).max(144.),
                    );
                } else {
                    let width = ui.available_width() - 300.;
                    ui.add_sized([width, 32.], egui::Label::new(&a.app_name).truncate());
                    if c::tool(ui, icon::X, l.t("Выбрать профиль", "Choose profile")).clicked()
                    {
                        a.app_name.clear();
                        a.history_profile = self.store.link.current();
                        load = true;
                    }
                }
                c::trailing(ui, |ui| {
                    load |= c::tool(ui, icon::ARROWS_CLOCKWISE, l.refresh()).clicked();
                    for (n, label) in [
                        (30, l.t("30 дн.", "30d")),
                        (7, l.t("7 дн.", "7d")),
                        (1, l.t("24 ч", "24h")),
                    ] {
                        load |= c::choice(ui, &mut a.days, n, label);
                    }
                });
            });
        });
        if load {
            self.load_history();
            return;
        }
        if pending {
            c::secondary(ui, l.t("Загрузка статистики…", "Loading traffic…"));
            return;
        }
        if a.history.is_empty() {
            c::empty(
                ui,
                icon::CHART_BAR,
                l.t("Нет данных за период", "No data for this period"),
                l.t(
                    "Попробуйте другой профиль или период.",
                    "Try a different profile or time range.",
                ),
            );
            return;
        }
        let mut totals = dto::Bytes::default();
        let mut max = 1;
        for bucket in &a.history {
            totals.add_bytes(bucket.bytes);
            max = max.max(bucket.bytes.up.saturating_add(bucket.bytes.down));
        }
        c::line(ui, 48., |ui| {
            c::section(
                ui,
                &format!("↓ {}    ↑ {}", l.bytes(totals.down), l.bytes(totals.up)),
            );
            c::trailing(ui, |ui| {
                c::caption(ui, "UTC");
            });
        });
        c::rule(ui);
        ScrollArea::vertical()
            .id_salt("history")
            .auto_shrink([false, false])
            .show_rows(ui, 27., a.history.len(), |ui, range| {
                for n in range {
                    let b = &a.history[a.history.len() - 1 - n];
                    let (rect, r) = ui
                        .allocate_exact_size(vec2(ui.available_width() - 5., 27.), Sense::hover());
                    let time = time::OffsetDateTime::from_unix_timestamp(b.start)
                        .map(|v| {
                            format!(
                                "{:02}.{:02}   {:02}:{:02}",
                                v.day(),
                                u8::from(v.month()),
                                v.hour(),
                                v.minute()
                            )
                        })
                        .unwrap_or_default();
                    c::clipped(
                        ui,
                        c::column(rect, 0., 110.),
                        &time,
                        FontId::monospace(13.),
                        p.subtle,
                        Align::LEFT,
                    );
                    let chart = c::column(rect, 119., rect.width() - 329.);
                    let mut x = chart.left();
                    for (count, color) in [(b.bytes.down, p.down), (b.bytes.up, p.up)] {
                        let w = chart.width() * count as f32 / max as f32;
                        if w > 0. {
                            ui.painter().rect_filled(
                                Rect::from_min_size(pos2(x, rect.center().y - 4.), vec2(w, 8.)),
                                2,
                                color,
                            );
                        }
                        x += w;
                    }
                    let value = format!("↓ {}    ↑ {}", l.bytes(b.bytes.down), l.bytes(b.bytes.up));
                    c::clipped(
                        ui,
                        c::column(rect, rect.width() - 201., 199.),
                        &value,
                        body(size::BODY),
                        p.text,
                        Align::RIGHT,
                    );
                    r.on_hover_text(format!("{time} UTC   ·   {value}"));
                }
            });
    }
}
