//! Profile and application totals are independent views of the same bytes.
//! Retain a fixed end time while paging and drill into the same interval.
use super::*;
use dto::{Subject, TrafficRow, TrafficScope};

const PAGE: u16 = 128;

pub(super) struct Traffic {
    scope: TrafficScope,
    subject: Option<Subject>,
    days: u8,
    until: i64,
    offset: u32,
    has_more: bool,
    rows: Vec<TrafficRow>,
    history: Vec<dto::Bucket>,
    pub request: Option<u64>,
}

impl Default for Traffic {
    fn default() -> Self {
        Self {
            scope: TrafficScope::Profiles,
            subject: None,
            days: 1,
            until: dto::now(),
            offset: 0,
            has_more: false,
            rows: vec![],
            history: vec![],
            request: None,
        }
    }
}

impl Traffic {
    fn load(&mut self, store: &mut Store, reset: bool) {
        if reset {
            self.until = dto::now();
            self.offset = 0;
        }
        self.rows.clear();
        self.has_more = false;
        self.history.clear();
        self.request = None;
        if !store.link.ready() {
            return;
        }
        let until = self.until;
        let from = until - i64::from(self.days) * 86_400;
        let command = match self.subject.clone() {
            Some(subject) => Op::History {
                subject,
                from,
                until,
            },
            None => Op::Traffic {
                scope: self.scope,
                from,
                until,
                offset: self.offset,
                limit: PAGE,
            },
        };
        self.request = Some(store.queue(command, Purpose::History));
    }

    pub fn accept(&mut self, id: u64, reply: Reply) -> Checked<()> {
        if self.request != Some(id) {
            return Ok(());
        }
        self.request = None;
        match reply {
            Reply::History(rows) if self.subject.is_some() => self.history = rows,
            Reply::Traffic(page) if self.subject.is_none() => {
                self.has_more = page.has_more;
                self.rows = page.rows;
            }
            _ => return Err(Issue::Protocol),
        }
        Ok(())
    }
}

fn subject_name(store: &Store, subject: &Subject, l: Lang) -> String {
    match subject {
        Subject::Profile(id) => store
            .profile(*id)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| format!("{} {id}", l.t("Профиль", "Profile"))),
        Subject::App(app) => app.rsplit(['\\', '/']).next().unwrap_or(app).to_owned(),
    }
}

impl App {
    pub(super) fn start_traffic(&mut self, subject: Option<Subject>) {
        let scope = if matches!(subject, Some(Subject::App(_))) {
            TrafficScope::Apps
        } else {
            TrafficScope::Profiles
        };
        self.activity.traffic = Traffic {
            subject,
            scope,
            ..Default::default()
        };
        self.activity.traffic.load(&mut self.store, true);
    }

    pub(super) fn traffic_view(&mut self, ui: &mut Ui) {
        let l = self.prefs.lang;
        let p = Palette::get(ui);
        let a = &mut self.activity.traffic;
        let mut reset = false;
        let mut back = false;
        c::line(ui, 36., |ui| {
            ui.spacing_mut().item_spacing.x = 4.;
            if let Some(subject) = &a.subject {
                back = c::tool(ui, icon::ARROW_LEFT, l.t("К списку", "Back to list")).clicked();
                let name = subject_name(&self.store, subject, l);
                ui.add_sized(
                    [ui.available_width() - 310., 30.],
                    egui::Label::new(name).truncate(),
                );
            } else {
                reset |= c::choice(
                    ui,
                    &mut a.scope,
                    TrafficScope::Profiles,
                    Page::Profiles.name(l),
                );
                reset |= c::choice(
                    ui,
                    &mut a.scope,
                    TrafficScope::Apps,
                    l.t("Приложения", "Applications"),
                );
            }
            c::trailing(ui, |ui| {
                reset |= c::tool(ui, icon::ARROWS_CLOCKWISE, l.refresh()).clicked();
                for (n, label) in [
                    (90, l.t("90 дн.", "90d")),
                    (30, l.t("30 дн.", "30d")),
                    (7, l.t("7 дн.", "7d")),
                    (1, l.t("24 ч", "24h")),
                ] {
                    reset |= c::choice(ui, &mut a.days, n, label);
                }
            });
        });
        if back {
            a.subject = None;
        }
        if reset || back {
            a.load(&mut self.store, reset);
            return;
        }
        if a.request.is_some() {
            c::secondary(ui, l.t("Загрузка статистики…", "Loading traffic…"));
            return;
        }
        if a.subject.is_none() {
            let mut navigate = false;
            c::line(ui, 36., |ui| {
                c::caption(ui, l.t("По объёму трафика", "By traffic volume"));
                c::trailing(ui, |ui| {
                    if a.has_more || a.offset > 0 {
                        ui.add_enabled_ui(a.has_more, |ui| {
                            if c::tool(ui, icon::CARET_RIGHT, l.t("Далее", "Next")).clicked() {
                                a.offset += u32::from(PAGE);
                                navigate = true;
                            }
                        });
                        c::caption(ui, format!("{}", a.offset / u32::from(PAGE) + 1));
                        ui.add_enabled_ui(a.offset > 0, |ui| {
                            if c::tool(ui, icon::CARET_LEFT, l.t("Назад", "Previous")).clicked()
                            {
                                a.offset = a.offset.saturating_sub(u32::from(PAGE));
                                navigate = true;
                            }
                        });
                    }
                    c::caption(ui, l.t("Приём и отправка", "Download and upload"));
                });
            });
            if navigate {
                a.load(&mut self.store, false);
                return;
            }
        }
        if a.history.is_empty() && a.rows.is_empty() {
            c::empty(
                ui,
                icon::CHART_BAR,
                l.t("Нет данных за период", "No data for this period"),
                if self.store.settings.stats {
                    l.t(
                        "Выберите другой период или источник.",
                        "Choose another period or source.",
                    )
                } else {
                    l.t(
                        "Сбор статистики выключен в настройках ядра.",
                        "Traffic collection is off in Core settings.",
                    )
                },
            );
            return;
        }
        if a.subject.is_none() {
            c::rule(ui);
            let mut selected = None;
            ScrollArea::vertical()
                .id_salt(("traffic", a.offset, a.scope == TrafficScope::Apps))
                .auto_shrink([false, false])
                .show_rows(ui, 40., a.rows.len(), |ui, range| {
                    for n in range {
                        let row = &a.rows[n];
                        let title = subject_name(&self.store, &row.subject, l);
                        let symbol = match row.subject {
                            Subject::App(_) => icon::APP_WINDOW,
                            _ => icon::GLOBE,
                        };
                        let stats = format!(
                            "↓ {}     ↑ {}",
                            l.bytes(row.bytes.down),
                            l.bytes(row.bytes.up)
                        );
                        let r = c::action_row(ui, symbol, &title, &stats);
                        if r.clicked() {
                            selected = Some(row.subject.clone());
                        }
                        if let Subject::App(path) = &row.subject {
                            r.on_hover_text(path);
                        }
                    }
                });
            if let Some(subject) = selected {
                a.subject = Some(subject);
                a.load(&mut self.store, false);
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_summary_cannot_replace_new_subject() {
        let mut traffic = Traffic {
            request: Some(2),
            subject: Some(Subject::Profile(1)),
            ..Default::default()
        };
        traffic
            .accept(
                1,
                Reply::Traffic(dto::TrafficPage {
                    rows: vec![],
                    has_more: true,
                }),
            )
            .unwrap();
        assert_eq!(traffic.request, Some(2));
        assert!(!traffic.has_more);
        traffic.accept(2, Reply::History(vec![])).unwrap();
        assert!(traffic.request.is_none());
    }
}
