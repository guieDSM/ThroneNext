use super::*;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum View {
    #[default]
    Plan,
    History,
    Live,
}

impl View {
    fn request(self, profile_id: Id) -> Op {
        match self {
            Self::Plan => Op::SelectorPlan { profile_id },
            Self::History => Op::SelectorHistory { profile_id },
            Self::Live => Op::Selector {},
        }
    }
}

#[derive(Default)]
pub(in crate::app) struct Inspector {
    id: Id,
    view: View,
    rows: Vec<(Id, String, String)>,
    selection: Option<dto::Selection>,
    pin: Option<Id>,
    built: usize,
}

impl App {
    pub(in crate::app) fn show_selector(&mut self, id: Id) {
        let view = if self.store.link.runtime.profile_id == Some(id) {
            View::Live
        } else {
            View::Plan
        };
        self.show(Dialog::Selector(Box::new(Inspector {
            id,
            view,
            ..Default::default()
        })));
        self.submit(view.request(id), Purpose::Selection);
    }

    pub(in crate::app) fn selector_result(&mut self, reply: Reply) {
        let l = self.prefs.lang;
        let Some(Dialog::Selector(form)) = &mut self.dialog else {
            return;
        };
        form.rows.clear();
        let name = |id| {
            self.store
                .profile(id)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| format!("#{id}"))
        };
        match reply {
            Reply::SelectorPlan(plan) => {
                let times = plan
                    .fresh
                    .into_iter()
                    .map(|m| (m.id, m.delay_ms))
                    .collect::<BTreeMap<_, _>>();
                let built = plan.built.into_iter().collect::<BTreeSet<_>>();
                form.built = built.len();
                for id in plan.pool {
                    let delay = times.get(&id).copied();
                    let latency = l.latency(
                        delay.and_then(|t| t.try_into().ok()),
                        delay.is_some_and(|t| t < 0),
                    );
                    let state = if built.contains(&id) {
                        l.t("В составе", "Included")
                    } else {
                        l.t("В резерве", "Reserve")
                    };
                    form.rows
                        .push((id, name(id), format!("{state}   ·   {latency}")));
                }
                for rejected in plan.rejected {
                    use dto::SkipReason::*;
                    let why = match rejected.reason {
                        Unsupported => l.t("Несовместимый протокол", "Incompatible protocol"),
                        ChainMember => l.t("Уже входит в цепочку", "Already in chain"),
                        Name => l.t("Не подходит по названию", "Filtered by name"),
                        Country => l.t("Не подходит по стране", "Filtered by country"),
                        Unavailable => l.t("Нет ответа", "No reply"),
                        PoolLimit => l.t("Превышен лимит кандидатов", "Candidate limit reached"),
                    };
                    form.rows.push((rejected.id, name(rejected.id), why.into()));
                }
            }
            Reply::SelectorHistory(mut entries) => {
                entries.sort_unstable_by_key(|e| std::cmp::Reverse(e.last));
                for e in entries {
                    let stats = format!(
                        "{} {}   ·   {} {}   ·   {}",
                        l.t("Запусков", "Builds"),
                        e.builds,
                        l.t("Ошибок", "Failures"),
                        e.fails,
                        backups::date(e.last)
                    );
                    form.rows.push((e.id, e.name, stats));
                }
            }
            Reply::Selection(s) => {
                form.pin = s.pinned_id;
                for tag in &s.members {
                    if let Some(id) = tag
                        .strip_prefix("member-")
                        .and_then(|v| v.parse::<Id>().ok())
                    {
                        let latency = s
                            .measurements
                            .iter()
                            .find(|m| m.id == id)
                            .map(|m| m.delay_ms);
                        let mut status = l.latency(latency, false);
                        if s.active_id == Some(id) {
                            status.push_str(l.t("   ·   Используется", "   ·   Active"));
                        }
                        form.rows.push((id, name(id), status));
                    }
                }
                form.selection = Some(s);
            }
            Reply::Ok => self.submit(Op::Selector {}, Purpose::Selection),
            _ => self.dialog_issue = Some(Issue::Protocol),
        }
    }

    pub(in crate::app) fn selector_inspector(&mut self, ui: &mut Ui, f: &mut Inspector) -> bool {
        let l = self.prefs.lang;
        if dialog_header(ui, l, l.t("Автовыбор сервера", "Server selection")) {
            return true;
        }
        c::caption(ui, self.server_name(f.id));
        let running = self.store.link.phase == Phase::Online
            && self.store.link.runtime.profile_id == Some(f.id);
        let old = f.view;
        let refresh = c::line(ui, 36., |ui| {
            c::choice(ui, &mut f.view, View::Plan, l.t("Состав", "Members"));
            c::choice(ui, &mut f.view, View::History, l.t("История", "History"));
            ui.add_enabled_ui(running, |ui| {
                c::choice(ui, &mut f.view, View::Live, l.t("Сейчас", "Live"));
            });
            c::trailing(ui, |ui| {
                c::tool(ui, icon::ARROWS_CLOCKWISE, l.refresh()).clicked()
            })
        });
        if f.view == View::Live && !running {
            c::caption(
                ui,
                l.t(
                    "Этот профиль больше не подключён.",
                    "This profile is no longer connected.",
                ),
            );
            return false;
        }
        if old != f.view || refresh {
            f.rows.clear();
            f.selection = None;
            f.built = 0;
            self.submit(f.view.request(f.id), Purpose::Selection);
        }
        if self.waiting.is_some() {
            return false;
        }
        if f.view == View::Plan {
            c::caption(
                ui,
                format!(
                    "{}   {}",
                    l.t("В конфигурации", "Included"),
                    l.profiles(f.built)
                ),
            );
        }
        if let Some(s) = &f.selection {
            let mut choices = vec![(None, l.t("Автоматически", "Automatic"))];
            choices.extend(
                f.rows
                    .iter()
                    .map(|(id, name, _)| (Some(*id), name.as_str())),
            );
            c::line(ui, 38., |ui| {
                c::combo(
                    ui,
                    "pinned",
                    &mut f.pin,
                    &choices,
                    ui.available_width() - 130.,
                );
                c::trailing(ui, |ui| {
                    ui.add_enabled_ui(f.pin != s.pinned_id, |ui| {
                        if c::primary(ui, l.t("Применить", "Apply"), "").clicked() {
                            self.submit(
                                Op::Select {
                                    member: f.pin.unwrap_or(-1),
                                },
                                Purpose::Selection,
                            );
                        }
                    });
                });
            });
            c::caption(
                ui,
                l.t(
                    "Смена сервера может прервать текущие соединения.",
                    "Changing servers may interrupt open connections.",
                ),
            );
        }
        if f.rows.is_empty() {
            c::caption(ui, l.t("Данных пока нет.", "No data yet."));
        } else {
            ScrollArea::vertical()
                .id_salt(("selection", f.view as u8))
                .max_height((ui.available_height() - 58.).clamp(124., 350.))
                .show_rows(ui, 42., f.rows.len(), |ui, range| {
                    for i in range {
                        let (id, name, details) = &f.rows[i];
                        let selected = f
                            .selection
                            .as_ref()
                            .is_some_and(|s| s.active_id == Some(*id));
                        let (area, r) =
                            ui.allocate_exact_size(vec2(ui.available_width(), 42.), Sense::hover());
                        c::pair(ui, area, name, details, selected);
                        r.on_hover_text(format!("{name}  #{id}\n{details}"));
                    }
                });
        }
        if f.view == View::Live {
            ui.add_enabled_ui(
                self.store.jobs.is_empty() && !self.store.pending(Purpose::Refresh),
                |ui| {
                    if c::plain(ui, l.t("Проверить ещё раз", "Recheck servers"), icon::TIMER)
                        .clicked()
                    {
                        self.store.queue(Op::Recheck {}, Purpose::Refresh);
                    }
                },
            );
        }
        false
    }
}
