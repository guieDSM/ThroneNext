//! Browsing never switches a live route. Keep a single route body and only
//! build/filter rule keys when the snapshot or the query changes.
use super::rule_editor::{Inspector, RouteForm, RuleForm};
use super::*;
use crate::routes::{self, Target};

#[derive(Default)]
pub(super) struct Routing {
    pub selected: Option<Id>,
    pub focus: bool,
    pub request: Option<(u64, Id)>,
    pub failed: bool,
    query: String,
    only_quick: bool,
    keys: Vec<String>,
    rows: Vec<usize>,
}

impl Routing {
    fn filter(&mut self, route: &dto::Route) {
        let q = self.query.trim().to_lowercase();
        self.rows = self
            .keys
            .iter()
            .enumerate()
            .filter_map(|(i, key)| {
                (key.contains(&q)
                    && (!self.only_quick || Target::managed(&route.rules[i]).is_some()))
                .then_some(i)
            })
            .collect();
    }
}

enum Command {
    Create,
    Edit,
    Clone,
    Activate,
    Delete,
    Refresh,
    Export,
    Exception,
    Inspect,
    Rule(Option<usize>),
    Remove(usize),
    Up(usize),
    Down(usize),
    Retry,
}

impl App {
    pub(super) fn invalidate_route(&mut self) {
        self.route_view = None;
        self.routing.keys.clear();
        self.routing.rows.clear();
        self.routing.request = None;
        self.routing.failed = false;
    }

    pub(super) fn route_ready(&mut self, token: u64, id: Id, mut route: Box<dto::Route>) {
        if self.routing.request != Some((token, id)) || self.routing.selected != Some(id) {
            return;
        }
        self.routing.request = None;
        // A subscription URL is credential material, not list data. Remote
        // profiles can only be refreshed, exported or copied into local ones.
        route.remote_url = None;
        self.routing.keys = route
            .rules
            .iter()
            .map(|rule| routes::compact_rule(rule).to_string().to_lowercase())
            .collect();
        self.routing.filter(&route);
        self.route_view = Some((id, route));
    }

    fn ensure_route(&mut self) {
        if self
            .routing
            .selected
            .is_none_or(|id| self.store.route(id).is_none())
        {
            self.routing.selected = self
                .store
                .link
                .desired
                .route_id
                .filter(|id| self.store.route(*id).is_some())
                .or_else(|| self.store.routes.first().map(|r| r.id));
            self.invalidate_route();
        }
        if self.store.link.ready()
            && let Some(id) = self.routing.selected
            && self.route_view.is_none()
            && self.routing.request.is_none()
            && !self.routing.failed
        {
            self.routing.request = Some((
                self.store
                    .queue(Op::GetRoute { id }, Purpose::LoadRoute(id)),
                id,
            ));
        }
    }

    pub(super) fn routes(&mut self, ui: &mut Ui) {
        self.ensure_route();
        let p = Palette::get(ui);
        let l = self.prefs.lang;
        let ready = self.store.link.ready();
        let mut command = None;
        c::line(ui, 40., |ui| {
            c::title(ui, Page::Routes.name(l));
            c::trailing(ui, |ui| {
                ui.add_enabled_ui(ready, |ui| {
                    ui.add_enabled_ui(!self.store.routes.is_empty(), |ui| {
                        if c::primary(ui, l.exception(), icon::PLUS).clicked() {
                            command = Some(Command::Exception);
                        }
                        if c::tool(ui, icon::TRAY_ARROW_UP, l.export()).clicked() {
                            command = Some(Command::Export);
                        }
                    });
                    if c::tool(ui, icon::TRAY_ARROW_DOWN, l.import()).clicked() {
                        self.import_route(None);
                    }
                });
            });
        });
        ui.add_space(10.);
        let Some(id) = self.routing.selected else {
            c::empty(
                ui,
                icon::GIT_BRANCH,
                l.t("Нет маршрутов", "No routing profiles"),
                l.t(
                    "Импортируйте правила или создайте маршрут.",
                    "Import rules or create a routing profile.",
                ),
            );
            ui.vertical_centered(|ui| {
                if c::plain(
                    ui,
                    l.t("Создать маршрут", "New routing profile"),
                    icon::PLUS,
                )
                .clicked()
                {
                    self.show(Dialog::RouteForm(Box::default()));
                }
            });
            return;
        };
        let info = self.store.route(id);
        let remote = info.is_some_and(|r| r.remote);
        let active = self.store.link.desired.route_id == Some(id);
        let current = self.store.link.runtime.route_id == Some(id);
        let locked = remote || self.route_locked(id);
        let mut selected = Some(id);
        c::surface(ui, |ui| {
            c::line(ui, 43., |ui| {
                let options = self
                    .store
                    .routes
                    .iter()
                    .map(|route| (Some(route.id), route.name.as_str()))
                    .collect::<Vec<_>>();
                c::combo(
                    ui,
                    "route",
                    &mut selected,
                    &options,
                    (ui.available_width() * 0.40).clamp(180., 322.),
                );
                if active {
                    c::glyph(ui, icon::CHECK_CIRCLE, 17., p.positive);
                    c::secondary(
                        ui,
                        if current {
                            l.t("Активен", "Active")
                        } else {
                            l.t("Для подключения", "Selected")
                        },
                    );
                } else if c::quiet(ui, l.t("Применить", "Use route")).clicked() {
                    command = Some(Command::Activate);
                }
                c::trailing(ui, |ui| {
                    let more = c::tool(ui, icon::DOTS_THREE, l.t("Действия", "Actions"));
                    egui::Popup::menu(&more).show(|ui| {
                        if ui.button(l.t("Создать копию", "Duplicate")).clicked() {
                            command = Some(Command::Clone);
                            ui.close();
                        }
                        if remote
                            && ui
                                .add_enabled(!current, egui::Button::new(l.refresh()))
                                .clicked()
                        {
                            command = Some(Command::Refresh);
                            ui.close();
                        }
                        if ui
                            .add_enabled(
                                !current && self.store.routes.len() > 1,
                                egui::Button::new(l.delete()),
                            )
                            .clicked()
                        {
                            command = Some(Command::Delete);
                            ui.close();
                        }
                    });
                    if c::tool(
                        ui,
                        icon::PLUS,
                        l.t("Создать маршрут", "New routing profile"),
                    )
                    .clicked()
                    {
                        command = Some(Command::Create);
                    }
                    if c::tool(
                        ui,
                        if locked {
                            icon::EYE
                        } else {
                            icon::PENCIL_SIMPLE
                        },
                        if locked {
                            l.t("Просмотреть", "View")
                        } else {
                            l.edit()
                        },
                    )
                    .clicked()
                    {
                        command = Some(Command::Edit);
                    }
                });
            });
            if let Some((_, route)) = &self.route_view {
                c::line(ui, 24., |ui| {
                    let outbound = target_name(l, &self.store, route.default_outbound);
                    c::caption(
                        ui,
                        format!("{}  {outbound}", l.t("По умолчанию", "Default")),
                    );
                    c::trailing(ui, |ui| {
                        if locked {
                            c::caption(
                                ui,
                                if remote {
                                    l.t("Подписка · только чтение", "Remote · read only")
                                } else {
                                    l.t("Только чтение", "Read only")
                                },
                            );
                        } else if route.raw {
                            c::caption(ui, l.t("Исходный JSON", "Raw JSON"));
                        }
                    });
                });
            }
        });
        if selected != Some(id) {
            self.routing.selected = selected;
            self.routing.query.clear();
            self.routing.only_quick = false;
            self.invalidate_route();
            ui.ctx().request_repaint();
            return;
        }
        ui.add_space(10.);
        if let Some((_, route)) = &self.route_view {
            let mut changed = false;
            c::line(ui, 36., |ui| {
                let a = &mut self.routing;
                changed |= c::choice(
                    ui,
                    &mut a.only_quick,
                    false,
                    l.t("Все правила", "All rules"),
                );
                changed |= c::choice(ui, &mut a.only_quick, true, l.t("Исключения", "Exceptions"));
                let w = (ui.available_width() - 137.).max(115.);
                changed |= c::search(
                    ui,
                    l,
                    &mut a.query,
                    l.t("Поиск правил", "Search rules"),
                    w,
                    &mut a.focus,
                )
                .changed();
                c::trailing(ui, |ui| {
                    ui.add_enabled_ui(!locked, |ui| {
                        if c::tool(ui, icon::PLUS, l.t("Добавить правило", "Add rule")).clicked()
                        {
                            command = Some(if a.only_quick {
                                Command::Exception
                            } else {
                                Command::Rule(None)
                            });
                        }
                    });
                    if c::quiet(ui, l.t("Проверить", "Inspect")).clicked() {
                        command = Some(Command::Inspect);
                    }
                });
            });
            if changed {
                self.routing.filter(route);
            }
            ui.add_space(4.);
            let (head, _) =
                ui.allocate_exact_size(vec2(ui.available_width() - 6., 24.), Sense::hover());
            for (rect, text) in rule_columns(head).into_iter().zip([
                "№",
                l.t("Условие", "Condition"),
                l.t("Действие", "Action"),
            ]) {
                c::clipped(ui, rect, text, body(size::CAPTION), p.subtle, Align::LEFT);
            }
            c::rule(ui);
            let count = self.routing.rows.len();
            if count == 0 {
                c::empty(
                    ui,
                    icon::LIST_BULLETS,
                    l.t("Правил нет", "No rules"),
                    if self.routing.query.is_empty() {
                        l.t(
                            "Для остальных запросов используется выход по умолчанию.",
                            "Other requests use the default outbound.",
                        )
                    } else {
                        l.t("Попробуйте другой запрос.", "Try a different search.")
                    },
                );
            } else {
                let mut scroll = ScrollArea::vertical()
                    .id_salt(("rules", id))
                    .auto_shrink([false, false]);
                if changed {
                    scroll = scroll.vertical_scroll_offset(0.);
                }
                ui.scope(|ui| {
                    ui.spacing_mut().item_spacing.y = 0.;
                    scroll.show_rows(ui, layout::ROW, count, |ui, range| {
                        for i in range {
                            let n = self.routing.rows[i];
                            let rule = &route.rules[n];
                            let (title, detail) = rule_text(l, rule);
                            let action = outcome(l, &self.store, rule.action, rule.outbound);
                            ui.push_id(("rule", n), |ui| {
                                ui.spacing_mut().item_spacing.x = 0.;
                                c::line(ui, layout::ROW, |ui| {
                                    let w = ui.available_width() - 6.;
                                    let (area, r) = ui.allocate_exact_size(
                                        vec2(w - 32., layout::ROW),
                                        Sense::click(),
                                    );
                                    c::row_background(ui, &r, false);
                                    r.widget_info(|| {
                                        egui::WidgetInfo::labeled(
                                            egui::WidgetType::Button,
                                            true,
                                            format!("{}  {title}  {detail}  {action}", n + 1),
                                        )
                                    });
                                    let [number, condition, result] = rule_columns(
                                        Rect::from_min_size(area.min, vec2(w, area.height())),
                                    );
                                    c::clipped(
                                        ui,
                                        number,
                                        &(n + 1).to_string(),
                                        body(size::CAPTION),
                                        p.subtle,
                                        Align::LEFT,
                                    );
                                    let cut = c::pair(ui, condition, &title, &detail, false);
                                    c::clipped(
                                        ui,
                                        result,
                                        &action,
                                        body(size::BODY),
                                        p.text,
                                        Align::LEFT,
                                    );
                                    if r.clicked() {
                                        command = Some(Command::Rule(Some(n)));
                                    }
                                    if cut {
                                        r.on_hover_text(format!("{title}\n{detail}"));
                                    }
                                    let more =
                                        c::tool(ui, icon::DOTS_THREE, l.t("Действия", "Actions"));
                                    egui::Popup::menu(&more).show(|ui| {
                                        for (label, enabled, action) in [
                                            (
                                                if locked {
                                                    l.t("Просмотреть", "View")
                                                } else {
                                                    l.edit()
                                                },
                                                true,
                                                Command::Rule(Some(n)),
                                            ),
                                            (
                                                l.t("Переместить выше", "Move up"),
                                                !locked && n > 0,
                                                Command::Up(n),
                                            ),
                                            (
                                                l.t("Переместить ниже", "Move down"),
                                                !locked && n + 1 < route.rules.len(),
                                                Command::Down(n),
                                            ),
                                            (l.delete(), !locked, Command::Remove(n)),
                                        ] {
                                            if ui
                                                .add_enabled(enabled, egui::Button::new(label))
                                                .clicked()
                                            {
                                                command = Some(action);
                                                ui.close();
                                            }
                                        }
                                    });
                                });
                            });
                        }
                    });
                });
            }
        } else if self.routing.failed {
            if c::plain(ui, l.t("Повторить", "Retry"), icon::ARROWS_CLOCKWISE).clicked() {
                command = Some(Command::Retry);
            }
        } else {
            c::secondary(ui, l.t("Загрузка правил…", "Loading rules…"));
        }
        if let Some(action) = command
            && ready
        {
            self.route_action(ui.ctx(), id, action, locked);
        }
    }

    fn route_action(&mut self, ctx: &Context, id: Id, cmd: Command, locked: bool) {
        match cmd {
            Command::Create => self.show(Dialog::RouteForm(Box::default())),
            Command::Activate => self.set_plan(
                ctx,
                Start {
                    route_id: Some(id),
                    ..self.current_plan()
                },
            ),
            Command::Export => self.export_route(id),
            Command::Exception => self.exception(Some(id), None),
            Command::Delete => self.show(Dialog::Confirm(Confirm::DeleteRoute(id))),
            Command::Refresh => {
                self.store.queue(Op::RefreshRoute { id }, Purpose::Refresh);
            }
            Command::Retry => self.invalidate_route(),
            Command::Inspect => self.show(Dialog::Inspect(Box::new(Inspector::new(id)))),
            _ => {
                let Some((_, route)) = &self.route_view else {
                    return;
                };
                match cmd {
                    Command::Edit | Command::Clone => {
                        let mut form = RouteForm::new(id, route, locked);
                        if matches!(cmd, Command::Clone) {
                            form.duplicate(self.prefs.lang);
                        }
                        self.show(Dialog::RouteForm(Box::new(form)));
                    }
                    Command::Rule(index) => {
                        let rule = index.map(|n| &route.rules[n]);
                        self.show(Dialog::Rule(Box::new(RuleForm::new(
                            id, index, rule, locked,
                        ))));
                    }
                    Command::Remove(index) => {
                        self.show(Dialog::Confirm(Confirm::DeleteRule(
                            id,
                            index,
                            Box::new(route.rules[index].clone()),
                        )));
                    }
                    Command::Up(n) | Command::Down(n) if !locked => {
                        let to = if matches!(cmd, Command::Up(_)) {
                            n - 1
                        } else {
                            n + 1
                        };
                        let mut route = route.clone();
                        route.rules.swap(n, to);
                        self.show(Dialog::Progress);
                        self.submit(
                            Op::SaveRoute {
                                id: Some(id),
                                route,
                            },
                            Purpose::SaveRoute,
                        );
                    }
                    _ => {}
                }
            }
        }
    }
}

fn rule_columns(rect: Rect) -> [Rect; 3] {
    let result = rect.width() - 184.;
    [
        c::column(rect, 5., 36.),
        c::column(rect, 47., result - 54.),
        c::column(rect, result, 144.),
    ]
}

pub(super) fn rule_text(l: Lang, rule: &dto::Rule) -> (String, String) {
    if let Some(t) = Target::managed(rule) {
        let description = match t {
            Target::Domain(_) => l.t("Точный домен", "Exact host"),
            Target::Suffix(_) => l.t("Домен и поддомены", "Domain and subdomains"),
            Target::Network(_) => l.t("IP или подсеть", "IP or network"),
            Target::App(_) => l.t("Приложение", "Application"),
            Target::Process(_) => l.t("Процесс", "Process"),
        };
        return (t.value(), description.into());
    }
    let compact = routes::compact_rule(rule);
    let name = routes::label(&compact);
    let mut detail = Vec::new();
    for (key, label) in [
        ("domain", l.t("Точный домен", "Exact host")),
        (
            "domain_suffix",
            l.t("Домен и поддомены", "Domain and subdomains"),
        ),
        ("domain_keyword", l.t("Часть имени", "Host contains")),
        ("domain_regex", l.t("Шаблон домена", "Host pattern")),
        ("ip_cidr", l.t("IP или подсеть", "IP or network")),
        ("process_name", l.t("Процесс", "Process")),
        ("process_path", l.t("Приложение", "Application")),
        ("process_path_regex", l.t("Шаблон пути", "Path pattern")),
        ("network", l.t("Сеть", "Network")),
        ("protocol", l.t("Протокол", "Protocol")),
        ("port", l.t("Порт", "Port")),
        ("rule_set", l.t("Набор правил", "Rule set")),
    ] {
        if let Some(values) = compact[key].as_array() {
            let item = values
                .first()
                .map(|s| {
                    s.as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| s.to_string())
                })
                .unwrap_or_default();
            let mut line = label.to_owned();
            if item != name && !item.is_empty() {
                line.push_str(&format!("  {item}"));
            }
            if values.len() > 1 {
                line.push_str(&format!(" +{}", values.len() - 1));
            }
            detail.push(line);
        }
    }
    if detail.is_empty() {
        detail.push(l.t("Составное правило", "Advanced rule").to_owned());
    }
    (name.into(), detail.join("   ·   "))
}

pub(super) fn outcome(
    l: Lang,
    store: &Store,
    action: dto::Action,
    target: Option<dto::Target>,
) -> String {
    use dto::Action::*;
    match action {
        Route => target
            .map(|target| target_name(l, store, target))
            .unwrap_or_else(|| l.t("Не определено", "Undetermined").into()),
        Reject => l.outbound("block").into(),
        HijackDns => l.outbound("hijack-dns").into(),
        Bypass => l.t("Обход", "Bypass").into(),
        RouteOptions => l.t("Параметры", "Options").into(),
        Sniff => l.t("Определить протокол", "Detect protocol").into(),
        Resolve => l.t("Запрос DNS", "DNS lookup").into(),
    }
}
pub(super) fn target_name(l: Lang, store: &Store, target: dto::Target) -> String {
    if let dto::Target::Profile(id) = target
        && let Some(p) = store.profile(id)
    {
        return p.name.clone();
    }
    l.outbound(&target.tag()).to_owned()
}
