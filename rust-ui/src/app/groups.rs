use super::*;
use crate::{
    core_client::dto::{Group, Secret},
    forms::GroupForm,
};

#[derive(Clone, Copy)]
enum GroupAction {
    Open,
    Edit,
    Archive,
    Refresh,
    Prune(bool),
    Delete,
    Up,
    Down,
}

impl App {
    pub(super) fn new_group(&mut self, subscription: Option<Secret>) {
        let name = subscription
            .as_ref()
            .and_then(|s| url::Url::parse(&s.0).ok())
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_default();
        let group = Group {
            name,
            subscription,
            ..Default::default()
        };
        self.show(Dialog::Group(Box::new(GroupForm {
            group,
            ..Default::default()
        })));
    }
    pub(super) fn group_keys(&mut self, ctx: &Context) {
        let key = |k| ctx.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, k));
        if key(egui::Key::F) {
            self.catalog.group_focus = true;
            return;
        }
        if ctx.wants_keyboard_input() {
            return;
        }
        if key(egui::Key::N) {
            self.new_group(None);
        }
        if key(egui::Key::U) {
            self.refresh_subscriptions();
        }
    }
    fn refresh_subscriptions(&mut self) {
        let ids = self
            .store
            .groups
            .iter()
            .filter(|g| g.subscribed && !g.archived)
            .map(|g| g.id)
            .collect::<Vec<_>>();
        if !self.store.link.ready()
            || !self.store.jobs.is_empty()
            || self.store.pending(Purpose::Refresh)
        {
            return;
        }
        for group_id in ids {
            self.store.queue(Op::Refresh { group_id }, Purpose::Refresh);
        }
    }
    pub(super) fn groups(&mut self, ui: &mut Ui) {
        let p = Palette::get(ui);
        let l = self.prefs.lang;
        let ready = self.store.link.ready();
        let can_refresh = ready
            && self.store.jobs.is_empty()
            && !self.store.pending(Purpose::Refresh)
            && self
                .store
                .groups
                .iter()
                .any(|g| g.subscribed && !g.archived);
        c::line(ui, 40., |ui| {
            c::title(ui, Page::Groups.name(l));
            c::trailing(ui, |ui| {
                ui.add_enabled_ui(ready, |ui| {
                    if c::primary(ui, l.add(), icon::PLUS).clicked() {
                        self.new_group(Some(Secret::default()));
                    }
                    if c::plain(ui, l.t("Новая группа", "New group"), icon::FOLDER_PLUS).clicked()
                    {
                        self.new_group(None);
                    }
                });
                ui.add_enabled_ui(can_refresh, |ui| {
                    if c::tool(
                        ui,
                        icon::ARROWS_CLOCKWISE,
                        l.t("Обновить подписки", "Refresh subscriptions"),
                    )
                    .clicked()
                    {
                        self.refresh_subscriptions();
                    }
                });
            });
        });
        ui.add_space(9.);
        c::line(ui, 36., |ui| {
            let width = ui.available_width();
            c::search(
                ui,
                l,
                &mut self.catalog.group_search,
                l.t("Поиск по группам", "Search groups"),
                (width * 0.55).min(380.),
                &mut self.catalog.group_focus,
            );
            c::trailing(ui, |ui| {
                c::choice(
                    ui,
                    &mut self.catalog.archived,
                    true,
                    l.t("Архив", "Archive"),
                );
                c::choice(
                    ui,
                    &mut self.catalog.archived,
                    false,
                    l.t("Активные", "Active"),
                );
            });
        });
        ui.add_space(8.);
        let q = self.catalog.group_search.to_lowercase();
        let groups = self
            .store
            .groups
            .iter()
            .filter(|g| g.archived == self.catalog.archived && g.name.to_lowercase().contains(&q))
            .collect::<Vec<_>>();
        if groups.is_empty() {
            c::empty(
                ui,
                icon::FOLDER,
                l.t("Групп нет", "No groups"),
                if self.catalog.archived {
                    l.t(
                        "Здесь появятся группы, которые вы перенесёте в архив.",
                        "Groups you archive will appear here.",
                    )
                } else {
                    l.t(
                        "Измените запрос или создайте группу.",
                        "Change your search or add a group.",
                    )
                },
            );
            return;
        }
        let mut command = None;
        let now = dto::now();
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .id_salt("groups")
            .show_rows(ui, 72., groups.len(), |ui, range| {
                for n in range {
                    let g = groups[n];
                    ui.push_id(g.id, |ui| {
                        c::line(ui, 72., |ui| {
                            let w = ui.available_width() - 124.;
                            let (rect, r) = ui.allocate_exact_size(vec2(w, 72.), Sense::click());
                            c::row_background(ui, &r, false);
                            r.widget_info(|| {
                                egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &g.name)
                            });
                            let symbol = if g.subscribed {
                                icon::RSS
                            } else {
                                icon::FOLDER
                            };
                            ui.painter().text(
                                pos2(rect.left() + 17., rect.center().y),
                                Align2::CENTER_CENTER,
                                symbol,
                                icon_font(21.),
                                if g.subscribed { p.tint } else { p.subtle },
                            );
                            let mut sub = l.profiles(g.count as usize);
                            if g.subscribed {
                                sub.push_str("   ·   ");
                                sub.push_str(&age(now, g.last_update, l));
                            } else {
                                sub.push_str(l.t("   ·   Локальная группа", "   ·   Local group"));
                            }
                            let extra = if g.quota.total.is_some() { 174. } else { 0. };
                            let mut cut = c::pair(
                                ui,
                                c::column(rect, 40., w - 48. - extra),
                                &g.name,
                                &sub,
                                false,
                            );
                            let mut title = format!("{}\n{}", g.name, sub);
                            if let Some(total) = g.quota.total {
                                let used = g
                                    .quota
                                    .download
                                    .unwrap_or_default()
                                    .saturating_add(g.quota.upload.unwrap_or_default());
                                let text = format!("{} / {}", l.bytes(used), l.bytes(total));
                                let bar = c::column(rect, w - 165., 156.);
                                cut |= c::clipped(
                                    ui,
                                    bar.translate(vec2(0., -9.)),
                                    &text,
                                    body(size::CAPTION),
                                    p.subtle,
                                    Align::LEFT,
                                );
                                let bar = Rect::from_min_size(
                                    pos2(bar.left(), bar.center().y + 8.),
                                    vec2(bar.width(), 4.),
                                );
                                let ratio = (used as f64 / total.max(1) as f64).min(1.) as f32;
                                ui.painter().rect_filled(bar, 2, p.line);
                                ui.painter().rect_filled(
                                    Rect::from_min_size(bar.min, vec2(bar.width() * ratio, 4.)),
                                    2,
                                    if ratio >= 0.95 { p.warning } else { p.tint },
                                );
                                title.push_str(&format!("\n{text}"));
                            }
                            if let Some(expires) = g.quota.expires_at {
                                let days = expires.saturating_sub(now).div_euclid(86400);
                                title.push('\n');
                                title.push_str(&if days < 0 {
                                    l.t("Срок истёк", "Expired").into()
                                } else {
                                    format!("{} {days}", l.t("Осталось дней", "Days left"))
                                });
                            }
                            if r.clicked() {
                                command = Some((g.id, GroupAction::Open));
                            }
                            if cut || g.quota.expires_at.is_some() {
                                r.on_hover_text(title);
                            }
                            if g.subscribed {
                                ui.add_enabled_ui(can_refresh && !g.archived, |ui| {
                                    if c::tool(ui, icon::ARROWS_CLOCKWISE, l.refresh()).clicked() {
                                        command = Some((g.id, GroupAction::Refresh));
                                    }
                                });
                            } else {
                                ui.add_space(32.);
                            }
                            if c::tool(ui, icon::PENCIL_SIMPLE, l.edit()).clicked() {
                                command = Some((g.id, GroupAction::Edit));
                            }
                            let more = c::tool(ui, icon::DOTS_THREE, l.t("Действия", "Actions"));
                            egui::Popup::menu(&more).show(|ui| {
                                for (a, label) in [
                                    (GroupAction::Open, l.t("Показать профили", "Show profiles")),
                                    (GroupAction::Up, l.t("Переместить выше", "Move up")),
                                    (GroupAction::Down, l.t("Переместить ниже", "Move down")),
                                    (
                                        GroupAction::Prune(false),
                                        l.t("Удалить дубликаты…", "Delete duplicates…"),
                                    ),
                                    (
                                        GroupAction::Prune(true),
                                        l.t("Удалить недоступные…", "Delete unavailable…"),
                                    ),
                                    (
                                        GroupAction::Archive,
                                        if g.archived {
                                            l.t("Извлечь из архива", "Unarchive")
                                        } else {
                                            l.t("В архив", "Archive")
                                        },
                                    ),
                                    (GroupAction::Delete, l.delete()),
                                ] {
                                    if ui.button(label).clicked() {
                                        command = Some((g.id, a));
                                        ui.close();
                                    }
                                }
                            });
                        });
                    });
                }
            });
        if let Some((id, action)) = command {
            match action {
                GroupAction::Open => {
                    self.catalog.filter = Filter {
                        group: Some(id),
                        ..Default::default()
                    };
                    self.catalog.selection.clear();
                    self.go(Page::Profiles);
                }
                GroupAction::Refresh => {
                    self.store
                        .queue(Op::Refresh { group_id: id }, Purpose::Refresh);
                }
                GroupAction::Edit => self.fetch(Op::GetGroup { id }, Purpose::EditGroup(id)),
                GroupAction::Archive => self.fetch(Op::GetGroup { id }, Purpose::ArchiveGroup(id)),
                GroupAction::Prune(unavailable) => {
                    self.show(Dialog::Confirm(Confirm::Prune { id, unavailable }));
                }
                GroupAction::Delete => {
                    if self.store.groups.len() <= 1 {
                        self.report(Issue::Conflict);
                    } else if self.store.group(id).is_some_and(|g| g.count > 0) {
                        self.report(Issue::GroupNotEmpty);
                    } else {
                        self.show(Dialog::Confirm(Confirm::DeleteGroup(id)));
                    }
                }
                GroupAction::Up | GroupAction::Down => {
                    let mut order = self.store.groups.iter().map(|g| g.id).collect::<Vec<_>>();
                    if let Some(old) = order.iter().position(|k| *k == id) {
                        let new = if matches!(action, GroupAction::Up) {
                            old.saturating_sub(1)
                        } else {
                            (old + 1).min(order.len() - 1)
                        };
                        if new != old {
                            order.swap(old, new);
                            self.store
                                .queue(Op::OrderGroups { ids: order }, Purpose::Mutate);
                        }
                    }
                }
            }
        }
    }
}

fn age(now: i64, updated: i64, l: Lang) -> String {
    if updated <= 0 {
        return l.t("Ещё не обновлялась", "Never updated").into();
    }
    let elapsed = now.saturating_sub(updated);
    let (n, unit) = match elapsed {
        ..60 => return l.t("Только что", "Just now").into(),
        60..3600 => (elapsed / 60, l.t("мин", "min")),
        3600..86400 => (elapsed / 3600, l.t("ч", "h")),
        _ => (elapsed / 86400, l.t("дн.", "d")),
    };
    format!("{n} {unit} {}", l.t("назад", "ago"))
}
