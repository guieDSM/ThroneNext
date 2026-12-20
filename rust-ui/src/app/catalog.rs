use super::*;
use crate::{forms::ProfileForm, search::Sort};
use std::sync::Arc;

#[derive(Default)]
pub(super) struct Catalog {
    pub filter: Filter,
    pub index: ProfileIndex,
    pub focus: bool,
    pub selection: BTreeSet<Id>,
    anchor: Option<usize>,
    version: u64,
    pub group_search: String,
    pub group_focus: bool,
    pub archived: bool,
}

#[derive(Clone, Copy)]
enum ItemAction {
    Inspect,
    Choose,
    Connect,
    Edit,
    Duplicate,
    Move,
    Copy,
    Export,
    Delete,
    Favorite,
    Test,
    Reset,
    Up,
    Down,
}

impl Catalog {
    fn refresh(&mut self, source: &Arc<Vec<crate::model::Profile>>, changed: bool) {
        if self.index.update(source, &self.filter) {
            self.anchor = None;
            if changed {
                self.selection.clear();
            }
            self.selection
                .retain(|id| self.index.position(*id).is_some());
        }
    }
    fn select(
        &mut self,
        id: Id,
        row: usize,
        profiles: &[crate::model::Profile],
        modifiers: egui::Modifiers,
    ) {
        if modifiers.shift
            && let Some(first) = self.anchor
        {
            if !modifiers.command {
                self.selection.clear();
            }
            let range =
                first.min(row)..=first.max(row).min(self.index.rows.len().saturating_sub(1));
            for i in range {
                self.selection.insert(profiles[self.index.rows[i]].id);
            }
            return;
        }
        self.anchor = Some(row);
        if modifiers.command {
            if !self.selection.insert(id) {
                self.selection.remove(&id);
            }
        } else {
            self.selection.clear();
            self.selection.insert(id);
        }
    }
}

impl App {
    pub(super) fn default_group(&self) -> Option<Id> {
        self.catalog
            .filter
            .group
            .filter(|id| self.store.group(*id).is_some())
            .or_else(|| {
                self.store
                    .groups
                    .iter()
                    .find(|g| !g.archived && !g.subscribed)
                    .or(self.store.groups.first())
                    .map(|g| g.id)
            })
    }
    pub(super) fn new_profile(&mut self) {
        if let Some(group) = self.default_group() {
            self.show(Dialog::Profile(Box::new(ProfileForm::new(
                group,
                dto::Protocol::Socks,
            ))));
        } else {
            self.new_group(None);
        }
    }
    pub(super) fn catalog_keys(&mut self, ctx: &Context) {
        use egui::{Key, Modifiers};
        // The IPC pump can replace the entire catalog immediately before
        // shortcuts run. Never apply a row index from the previous snapshot.
        self.catalog.refresh(&self.store.profiles, false);
        let key = |mods, k| ctx.input_mut(|i| i.consume_key(mods, k));
        if key(Modifiers::COMMAND, Key::F) {
            self.catalog.focus = true;
            return;
        }
        if ctx.wants_keyboard_input() {
            return;
        }
        if key(Modifiers::COMMAND, Key::N) {
            self.new_profile();
            return;
        }
        if key(Modifiers::COMMAND, Key::A) {
            self.catalog.selection = self
                .catalog
                .index
                .rows
                .iter()
                .map(|&i| self.store.profiles[i].id)
                .collect();
        }
        if key(Modifiers::NONE, Key::Escape) {
            self.catalog.selection.clear();
            return;
        }
        if self.catalog.selection.is_empty() {
            return;
        }
        for (mods, k, action) in [
            (Modifiers::NONE, Key::Delete, ItemAction::Delete),
            (Modifiers::NONE, Key::Enter, ItemAction::Connect),
            (Modifiers::NONE, Key::F2, ItemAction::Edit),
            (Modifiers::COMMAND, Key::D, ItemAction::Duplicate),
        ] {
            if key(mods, k) && (self.catalog.selection.len() == 1 || k == Key::Delete) {
                let ids = self.catalog.selection.iter().copied().collect();
                self.profile_action(ctx, action, ids);
                return;
            }
        }
    }

    pub(super) fn profiles(&mut self, ui: &mut Ui) {
        let l = self.prefs.lang;
        let p = Palette::get(ui);
        let ready = self.store.link.ready();
        let source = self.store.profiles.clone();
        if self.catalog.version != self.store.catalog_version {
            self.catalog.version = self.store.catalog_version;
            if self
                .catalog
                .filter
                .group
                .is_some_and(|id| self.store.group(id).is_none())
            {
                self.catalog.filter.group = None;
            }
        }
        c::line(ui, 40., |ui| {
            c::title(ui, Page::Profiles.name(l));
            c::trailing(ui, |ui| {
                ui.add_enabled_ui(ready, |ui| {
                    if c::primary(ui, l.add(), icon::PLUS).clicked() {
                        self.new_profile();
                    }
                    if c::plain(ui, l.import(), icon::TRAY_ARROW_DOWN).clicked() {
                        self.import_profiles(None);
                    }
                });
            });
        });
        ui.add_space(9.);
        let mut filter_changed = false;
        c::line(ui, 36., |ui| {
            let filter = &mut self.catalog.filter;
            let width = ui.available_width();
            let group_width = (width * 0.23).clamp(125., 199.);
            let sort_width = if l == Lang::Ru { 132. } else { 115. };
            let search_width = (width - group_width - sort_width - 64.).max(152.);
            filter_changed |= c::search(
                ui,
                l,
                &mut filter.text,
                l.t("Поиск по профилям", "Search profiles"),
                search_width,
                &mut self.catalog.focus,
            )
            .on_hover_text(l.t(
                "Название, адрес, протокол, страна или port:443",
                "Name, address, protocol, country or port:443",
            ))
            .changed();
            let mut groups = vec![(None, l.t("Все группы", "All groups"))];
            groups.extend(
                self.store
                    .groups
                    .iter()
                    .map(|g| (Some(g.id), g.name.as_str())),
            );
            filter_changed |= c::combo(ui, "group_scope", &mut filter.group, &groups, group_width);
            filter_changed |= c::combo(
                ui,
                "sort",
                &mut filter.sort,
                &[
                    (Sort::Original, l.t("По порядку", "Original")),
                    (Sort::Name, l.t("По имени", "Name")),
                    (Sort::Latency, l.t("По задержке", "Latency")),
                    (Sort::Traffic, l.t("По трафику", "Traffic")),
                ],
                sort_width,
            );
            let favorite = c::button(
                ui,
                "",
                icon::STAR,
                if filter.favorites {
                    c::Kind::Selected
                } else {
                    c::Kind::Quiet
                },
            );
            let label = l.t("Только избранные", "Favorites only");
            favorite.widget_info(|| {
                egui::WidgetInfo::selected(
                    egui::WidgetType::Checkbox,
                    true,
                    filter.favorites,
                    label,
                )
            });
            if favorite.on_hover_text(label).clicked() {
                filter.favorites = !filter.favorites;
                filter_changed = true;
            }
        });
        self.catalog.refresh(&source, filter_changed);
        ui.add_space(4.);
        let count = self.catalog.index.rows.len();
        if count == 0 {
            if self.store.loading() {
                c::secondary(ui, l.t("Загрузка профилей…", "Loading profiles…"));
                return;
            }
            let empty = source.is_empty();
            c::empty(
                ui,
                icon::STACK,
                if empty {
                    l.t("Добавьте первый профиль", "Add your first profile")
                } else {
                    l.t("Нет подходящих профилей", "No matching profiles")
                },
                if empty {
                    l.t(
                        "Вставьте ссылку, откройте файл или создайте профиль вручную.",
                        "Paste a link, open a file or create a profile manually.",
                    )
                } else {
                    l.t(
                        "Измените запрос или выберите другую группу.",
                        "Change your search or choose another group.",
                    )
                },
            );
            ui.vertical_centered(|ui| {
                if empty {
                    if c::plain(
                        ui,
                        l.t("Вставить из буфера", "Paste from clipboard"),
                        icon::CLIPBOARD_TEXT,
                    )
                    .clicked()
                    {
                        self.paste(Destination::Auto);
                    }
                } else if c::plain(ui, l.t("Сбросить фильтры", "Clear filters"), "").clicked()
                {
                    self.catalog.filter = Filter::default();
                }
            });
            return;
        }
        let labels = [
            l.t("Профиль", "Profile"),
            l.group(),
            l.t("Задержка", "Latency"),
            l.t("Трафик", "Traffic"),
        ];
        let (head, _) =
            ui.allocate_exact_size(vec2(ui.available_width() - 6., 23.), Sense::hover());
        for (rect, label) in columns(head).into_iter().zip(labels) {
            c::clipped(ui, rect, label, body(size::CAPTION), p.subtle, Align::LEFT);
        }
        c::rule(ui);
        let mut action = None;
        let mut list = ScrollArea::vertical()
            .id_salt("catalog")
            .auto_shrink([false, false])
            .max_height(
                (((ui.available_height() - 47.) / layout::ROW).floor() * layout::ROW).max(104.),
            );
        if filter_changed {
            list = list.vertical_scroll_offset(0.);
        }
        ui.scope(|ui| {
            ui.spacing_mut().item_spacing.y = 0.;
            list.show_rows(ui, layout::ROW, count, |ui, range| {
                for n in range {
                    let row = &source[self.catalog.index.rows[n]];
                    let id = row.id;
                    let selected = self.catalog.selection.contains(&id);
                    let current = self.store.link.current() == Some(id);
                    let active = self.store.link.runtime.profile_id == Some(id);
                    let group = self
                        .store
                        .group(row.group)
                        .map(|g| g.name.as_str())
                        .unwrap_or_default();
                    let latency = l.latency(row.latency, row.unavailable);
                    let detail =
                        format!("{}   ·   {}", row.protocol.to_uppercase(), row.endpoint());
                    let label = format!("{}  {}  {}  {}", row.name, detail, group, latency);
                    ui.push_id(("profile", id), |ui| {
                        ui.spacing_mut().item_spacing.x = 0.;
                        c::line(ui, layout::ROW, |ui| {
                            let w = ui.available_width() - 6.;
                            let (area, r) =
                                ui.allocate_exact_size(vec2(w - 64., layout::ROW), Sense::click());
                            let rect = Rect::from_min_size(area.min, vec2(w, area.height()));
                            c::row_background(ui, &r, selected);
                            r.widget_info(|| {
                                egui::WidgetInfo::selected(
                                    egui::WidgetType::SelectableLabel,
                                    true,
                                    selected,
                                    &label,
                                )
                            });
                            if current {
                                ui.painter().text(
                                    pos2(area.left() + 13., area.center().y),
                                    Align2::CENTER_CENTER,
                                    if active {
                                        icon::CHECK_CIRCLE
                                    } else {
                                        icon::CHECK
                                    },
                                    icon_font(17.),
                                    if active { p.positive } else { p.tint },
                                );
                            }
                            let [name, group_rect, ping, bytes] = columns(rect);
                            let cut = c::pair(ui, name, &row.name, &detail, current);
                            let cut = c::clipped(
                                ui,
                                group_rect,
                                group,
                                body(size::BODY),
                                p.subtle,
                                Align::LEFT,
                            ) || cut;
                            c::clipped(
                                ui,
                                ping,
                                &latency,
                                body(size::BODY),
                                if row.unavailable { p.error } else { p.text },
                                Align::LEFT,
                            );
                            c::clipped(
                                ui,
                                bytes,
                                &l.bytes(row.traffic),
                                body(size::BODY),
                                p.subtle,
                                Align::LEFT,
                            );
                            if r.double_clicked() {
                                action = Some((ItemAction::Connect, vec![id]));
                            } else if r.clicked() {
                                self.catalog
                                    .select(id, n, &source, ui.input(|i| i.modifiers));
                            }
                            r.context_menu(|ui| {
                                if let Some(a) = item_menu(
                                    ui,
                                    l,
                                    current,
                                    active,
                                    row.protocol == "autoselector",
                                ) {
                                    action = Some((a, vec![id]));
                                }
                            });
                            if cut {
                                r.on_hover_text(&label);
                            }
                            let fav = c::button(
                                ui,
                                "",
                                icon::STAR,
                                if row.favorite {
                                    c::Kind::Selected
                                } else {
                                    c::Kind::Quiet
                                },
                            );
                            let fav_label = if row.favorite {
                                l.t("Убрать из избранного", "Remove from favorites")
                            } else {
                                l.t("В избранное", "Add to favorites")
                            };
                            fav.widget_info(|| {
                                egui::WidgetInfo::selected(
                                    egui::WidgetType::Checkbox,
                                    true,
                                    row.favorite,
                                    fav_label,
                                )
                            });
                            if fav.on_hover_text(fav_label).clicked() {
                                action = Some((ItemAction::Favorite, vec![id]));
                            }
                            let more = c::tool(ui, icon::DOTS_THREE, l.t("Действия", "Actions"));
                            egui::Popup::menu(&more).show(|ui| {
                                if let Some(a) = item_menu(
                                    ui,
                                    l,
                                    current,
                                    active,
                                    row.protocol == "autoselector",
                                ) {
                                    action = Some((a, vec![id]));
                                }
                            });
                        });
                    });
                }
            });
        });
        c::rule(ui);
        let selected = self.catalog.selection.len();
        c::line(ui, 36., |ui| {
            if selected == 0 {
                c::secondary(ui, l.profiles(count));
                c::trailing(ui, |ui| {
                    if c::plain(ui, l.t("Проверить список", "Test list"), icon::PULSE).clicked()
                    {
                        action = Some((
                            ItemAction::Test,
                            self.catalog
                                .index
                                .rows
                                .iter()
                                .map(|&i| source[i].id)
                                .collect(),
                        ));
                    }
                });
            } else {
                if c::tool(ui, icon::X, l.t("Снять выделение", "Clear selection")).clicked()
                {
                    self.catalog.selection.clear();
                }
                c::secondary(ui, format!("{}  {selected}", l.t("Выбрано", "Selected")));
                c::trailing(ui, |ui| {
                    let mut do_action = |a| {
                        action = Some((a, self.catalog.selection.iter().copied().collect()));
                    };
                    if selected == 1
                        && let Some(id) = self.catalog.selection.first()
                    {
                        let active = self.store.link.runtime.profile_id == Some(*id);
                        if c::primary(
                            ui,
                            if active { l.disconnect() } else { l.connect() },
                            icon::POWER,
                        )
                        .clicked()
                        {
                            do_action(ItemAction::Connect);
                        }
                        if c::tool(ui, icon::PENCIL_SIMPLE, l.edit()).clicked() {
                            do_action(ItemAction::Edit);
                        }
                    }
                    if c::tool(ui, icon::TRASH, l.delete()).clicked() {
                        do_action(ItemAction::Delete);
                    }
                    if c::tool(ui, icon::SHARE_FAT, l.export()).clicked() {
                        do_action(ItemAction::Export);
                    }
                    if c::tool(ui, icon::FOLDER, l.t("Переместить", "Move")).clicked() {
                        do_action(ItemAction::Move);
                    }
                    if c::tool(ui, icon::COPY, l.t("Копировать в группу", "Copy to group"))
                        .clicked()
                    {
                        do_action(ItemAction::Copy);
                    }
                    if c::tool(ui, icon::PULSE, l.t("Проверить", "Test")).clicked() {
                        do_action(ItemAction::Test);
                    }
                });
            }
        });
        drop(source);
        if let Some((command, ids)) = action {
            self.profile_action(ui.ctx(), command, ids);
        }
    }

    fn profile_action(&mut self, ctx: &Context, action: ItemAction, ids: Vec<Id>) {
        if !self.store.link.ready() {
            self.report(Issue::Busy);
            return;
        }
        let Some(&id) = ids.first() else {
            return;
        };
        let active = self.store.link.runtime.profile_id;
        let current = self.store.link.current() == Some(id);
        let Some(profile) = self.store.profile(id) else {
            return;
        };
        let group = profile.group;
        match action {
            ItemAction::Connect if active == Some(id) => self.toggle(ctx),
            ItemAction::Choose | ItemAction::Connect => {
                let plan = Start {
                    profile_id: id,
                    ..self.current_plan()
                };
                if matches!(action, ItemAction::Choose) || active.is_some() {
                    self.set_plan(ctx, plan);
                } else {
                    self.request_start(plan);
                }
                if !current {
                    self.catalog.selection.clear();
                }
            }
            ItemAction::Edit | ItemAction::Duplicate => {
                if active == Some(id) && matches!(action, ItemAction::Edit) {
                    self.report(Issue::Active);
                    return;
                }
                self.fetch(
                    Op::GetProfile { id },
                    Purpose::EditProfile(id, matches!(action, ItemAction::Duplicate)),
                );
            }
            ItemAction::Inspect => self.show_selector(id),
            ItemAction::Favorite => {
                let favorite = if self.store.favorites.remove(&id) {
                    false
                } else {
                    self.store.favorites.insert(id);
                    true
                };
                if let Some(i) = self.catalog.index.position(id) {
                    Arc::make_mut(&mut self.store.profiles)[i].favorite = favorite;
                }
            }
            ItemAction::Delete => {
                if active.is_some_and(|id| ids.contains(&id)) {
                    self.report(Issue::Active);
                    return;
                }
                self.show(Dialog::Confirm(Confirm::DeleteProfiles(ids)));
            }
            ItemAction::Reset => self.show(Dialog::Confirm(Confirm::ResetTraffic(id))),
            ItemAction::Move | ItemAction::Copy => {
                let dest = self
                    .store
                    .groups
                    .iter()
                    .find(|g| g.id != group)
                    .map(|g| g.id)
                    .unwrap_or(group);
                self.show(Dialog::Move(ids, dest, matches!(action, ItemAction::Copy)));
            }
            ItemAction::Export => self.export_profiles(ids),
            ItemAction::Test => self.show(Dialog::Test(ids, dto::TestKind::Tcp)),
            ItemAction::Up | ItemAction::Down => {
                let mut order: Vec<_> = self
                    .store
                    .profiles
                    .iter()
                    .filter(|p| p.group == group)
                    .map(|p| p.id)
                    .collect();
                if let Some(old) = order.iter().position(|k| *k == id) {
                    let new = if matches!(action, ItemAction::Up) {
                        old.saturating_sub(1)
                    } else {
                        (old + 1).min(order.len() - 1)
                    };
                    if new != old {
                        order.swap(old, new);
                        self.store.queue(
                            Op::OrderProfiles {
                                ids: order,
                                group_id: group,
                            },
                            Purpose::Mutate,
                        );
                    }
                }
            }
        }
    }
}

fn columns(r: Rect) -> [Rect; 4] {
    let usable = r.width() - 92.;
    let traffic = 91.;
    let ping = 94.;
    let group = (usable * 0.22).max(76.);
    let name = usable - traffic - ping - group;
    [
        c::column(r, 28., name - 8.),
        c::column(r, 28. + name, group - 8.),
        c::column(r, 28. + name + group, ping - 6.),
        c::column(r, 28. + name + group + ping, traffic - 4.),
    ]
}

fn item_menu(
    ui: &mut Ui,
    l: Lang,
    current: bool,
    active: bool,
    selector: bool,
) -> Option<ItemAction> {
    ui.set_min_width(182.);
    let mut action = None;
    if selector
        && ui
            .button(l.t("Автовыбор сервера", "Server selection"))
            .clicked()
    {
        ui.close();
        return Some(ItemAction::Inspect);
    }
    for (item, text, enabled) in [
        (
            ItemAction::Connect,
            if active { l.disconnect() } else { l.connect() },
            true,
        ),
        (ItemAction::Choose, l.t("Выбрать", "Select"), !current),
        (ItemAction::Test, l.t("Проверить", "Test"), true),
        (ItemAction::Edit, l.edit(), !active),
        (
            ItemAction::Duplicate,
            l.t("Создать копию", "Duplicate"),
            true,
        ),
        (
            ItemAction::Copy,
            l.t("Копировать в группу", "Copy to group"),
            true,
        ),
        (
            ItemAction::Move,
            l.t("Переместить в группу", "Move to group"),
            true,
        ),
        (
            ItemAction::Up,
            l.t("Выше в группе", "Move up in group"),
            true,
        ),
        (
            ItemAction::Down,
            l.t("Ниже в группе", "Move down in group"),
            true,
        ),
        (ItemAction::Export, l.export(), true),
        (
            ItemAction::Reset,
            l.t("Сбросить трафик", "Reset traffic"),
            true,
        ),
        (ItemAction::Delete, l.delete(), !active),
    ] {
        if ui.add_enabled(enabled, egui::Button::new(text)).clicked() {
            action = Some(item);
            ui.close();
        }
    }
    action
}
