use super::routing::{outcome, rule_text};
use super::*;
use crate::routes::{self, Target};

#[derive(Default)]
pub(super) struct RouteForm {
    pub binding: rule_sets::Binding,
    id: Option<Id>,
    route: dto::Route,
    original: Option<dto::Route>,
    advanced: Option<String>,
    locked: bool,
}

impl RouteForm {
    pub(super) fn new(id: Id, route: &dto::Route, locked: bool) -> Self {
        Self {
            binding: Default::default(),
            id: Some(id),
            route: route.clone(),
            original: Some(route.clone()),
            advanced: None,
            locked,
        }
    }
    pub(super) fn duplicate(&mut self, l: Lang) {
        self.id = None;
        self.original = None;
        self.route.name.push_str(l.t(" (копия)", " (copy)"));
        self.route.remote_url = None;
        self.route.auto_update = false;
        self.route.prevent_modifications = false;
        self.locked = false;
    }
    fn build(&self) -> Checked<dto::Route> {
        let mut route = if let Some(text) = &self.advanced {
            let json =
                dto::strict_json(text.as_bytes(), dto::MAX_DOCUMENT).map_err(|_| Issue::Json)?;
            let mut route: dto::Route =
                serde_json::from_value(json).map_err(|_| Issue::InvalidRoute)?;
            if route.remote_url.is_some() || route.auto_update {
                return Err(Issue::InvalidRoute);
            }
            for set in &mut route.rule_set {
                if set.origin.is_some() {
                    return Err(Issue::InvalidRoute);
                }
                if let Some(source) = self.route.rule_set.iter().find(|s| s.tag == set.tag) {
                    set.origin.clone_from(&source.origin);
                }
            }
            route.name = self.route.name.clone();
            route
        } else {
            self.route.clone()
        };
        if route.rules.len() > dto::MAX_RULES {
            return Err(Issue::TooLarge);
        }
        route.name = validation::name(&route.name)?;
        Ok(route)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Field {
    #[default]
    Suffix,
    Domain,
    Network,
    App,
    Process,
    Keyword,
    Set,
}

pub(super) struct RuleForm {
    route_id: Id,
    index: Option<usize>,
    original: Option<dto::Rule>,
    name: String,
    value: String,
    field: Field,
    target: dto::Target,
    advanced: Option<String>,
    locked: bool,
    managed: bool,
}

impl RuleForm {
    pub(super) fn new(
        route_id: Id,
        index: Option<usize>,
        rule: Option<&dto::Rule>,
        locked: bool,
    ) -> Self {
        let mut draft = Self {
            route_id,
            index,
            original: rule.cloned(),
            name: String::new(),
            value: String::new(),
            field: Field::Suffix,
            target: dto::Target::DIRECT,
            advanced: None,
            locked,
            managed: false,
        };
        if let Some(rule) = rule {
            if let Some(target) = Target::managed(rule)
                && !locked
            {
                draft.value = target.value();
                draft.field = match target {
                    Target::Suffix(_) => Field::Suffix,
                    Target::Domain(_) => Field::Domain,
                    Target::Network(_) => Field::Network,
                    Target::App(_) => Field::App,
                    Target::Process(_) => Field::Process,
                };
                draft.managed = true;
            } else {
                draft.advanced = Some(format!("{:#}", routes::compact_rule(rule)));
            }
        }
        draft
    }
    fn build(&self) -> Checked<dto::Rule> {
        if let Some(text) = &self.advanced {
            let json =
                dto::strict_json(text.as_bytes(), dto::MAX_DOCUMENT).map_err(|_| Issue::Json)?;
            let rule: dto::Rule = serde_json::from_value(json).map_err(|_| Issue::InvalidRoute)?;
            if rule.action == dto::Action::Route && rule.outbound.is_none() {
                return Err(Issue::InvalidRoute);
            }
            return Ok(rule);
        }
        let text = self.value.trim();
        let quick = self.managed && self.target == dto::Target::DIRECT;
        let mut rule = match self.field {
            Field::Domain | Field::Suffix => {
                let host = validation::host(text.trim_start_matches("*."))?;
                if host.parse::<std::net::IpAddr>().is_ok() {
                    return Err(Issue::Address);
                }
                let target = if self.field == Field::Domain {
                    Target::Domain(host)
                } else {
                    Target::Suffix(host)
                };
                target.for_rule(self.target, quick)
            }
            Field::Network => {
                let target = Target::site(text)?;
                if !matches!(target, Target::Network(_)) {
                    return Err(Issue::Address);
                }
                target.for_rule(self.target, quick)
            }
            Field::App => Target::App(validation::application(text)?).for_rule(self.target, quick),
            Field::Process => {
                if text.contains(['\\', '/', '*', '?']) {
                    return Err(Issue::Application);
                }
                Target::Process(validation::name(text)?).for_rule(self.target, quick)
            }
            Field::Set => dto::Rule {
                kind: "custom".into(),
                outbound: Some(self.target),
                rule_set: vec![validation::name(text)?],
                name: text.into(),
                ..Default::default()
            },
            Field::Keyword => dto::Rule {
                kind: "custom".into(),
                outbound: Some(self.target),
                domain_keyword: vec![validation::name(text)?],
                name: text.into(),
                ..Default::default()
            },
        };
        if !quick && !self.name.is_empty() {
            rule.name = validation::name(&self.name)?;
        }
        if self.target == dto::Target::BLOCK {
            rule.action = dto::Action::Reject;
            rule.outbound = None;
        }
        Ok(rule)
    }
}

pub(super) struct Inspector {
    id: Id,
    pub text: String,
    port: String,
    protocol: String,
    network: Option<&'static str>,
    pub result: Option<dto::Decision>,
}

impl Inspector {
    pub fn new(id: Id) -> Self {
        Self {
            id,
            text: String::new(),
            port: String::new(),
            protocol: String::new(),
            network: None,
            result: None,
        }
    }
    fn probe(&self) -> Checked<dto::Probe> {
        let mut probe = Target::inspect(&self.text)?.probe();
        if !self.port.trim().is_empty() {
            probe.port = Some(validation::port(&self.port)?);
        }
        if !self.protocol.trim().is_empty() {
            probe.protocol = Some(validation::name(&self.protocol)?);
        }
        probe.network = self.network.map(str::to_owned);
        Ok(probe)
    }
}

impl App {
    fn target_combo(&self, ui: &mut Ui, value: &mut dto::Target, label: &str) {
        let l = self.prefs.lang;
        let mut options = vec![
            (dto::Target::PROXY, l.outbound("proxy")),
            (dto::Target::DIRECT, l.outbound("direct")),
            (dto::Target::BLOCK, l.outbound("block")),
            (dto::Target::WARP, "WARP"),
        ];
        options.extend(
            self.store
                .profiles
                .iter()
                .map(|p| (dto::Target::Profile(p.id), p.name.as_str())),
        );
        c::field_label(ui, label);
        c::combo(ui, "outbound", value, &options, ui.available_width());
    }

    pub(super) fn route_editor(&mut self, ui: &mut Ui, form: &mut RouteForm) -> bool {
        let l = self.prefs.lang;
        let title = if form.locked {
            l.t("Просмотр маршрута", "View route")
        } else if form.id.is_some() {
            l.t("Изменить маршрут", "Edit route")
        } else {
            l.t("Новый маршрут", "New route")
        };
        if dialog_header(ui, l, title) {
            return true;
        }
        ui.add_enabled_ui(!form.locked, |ui| {
            c::input(
                ui,
                l.name(),
                &mut form.route.name,
                l.t("Название маршрута", "Routing profile name"),
            );
        });
        if let Some(text) = &mut form.advanced {
            if form.locked {
                ScrollArea::vertical().max_height(256.).show(ui, |ui| {
                    ui.add(egui::Label::new(RichText::new(text.as_str()).monospace()).wrap());
                });
            } else {
                c::multi(
                    ui,
                    l.t(
                        "Правила и параметры ядра (JSON)",
                        "Core rules and settings (JSON)",
                    ),
                    text,
                    12,
                );
            }
            if c::quiet(ui, l.t("К параметрам", "Show settings")).clicked() {
                match form.build() {
                    Ok(route) => {
                        form.route = route;
                        form.advanced = None;
                        self.dialog_issue = None;
                    }
                    Err(e) => self.dialog_issue = Some(e),
                }
            }
        } else {
            ui.add_enabled_ui(!form.locked, |ui| {
                self.target_combo(
                    ui,
                    &mut form.route.default_outbound,
                    l.t("Выход по умолчанию", "Default outbound"),
                );
                for (key, label, value) in [
                    (
                        "process",
                        l.t("Определение процесса", "Process lookup"),
                        &mut form.route.find_process,
                    ),
                    (
                        "interface",
                        l.t("Выбор интерфейса", "Interface detection"),
                        &mut form.route.auto_detect_interface,
                    ),
                ] {
                    c::line(ui, 38., |ui| {
                        ui.label(label);
                        c::trailing(ui, |ui| {
                            c::combo(
                                ui,
                                key,
                                value,
                                &[
                                    (None, l.t("Авто", "Automatic")),
                                    (Some(true), l.t("Включено", "On")),
                                    (Some(false), l.t("Выключено", "Off")),
                                ],
                                146.,
                            );
                        });
                    });
                }
            });
            self.binding(ui, &mut form.binding, &mut form.route, form.locked);
            if c::quiet(ui, l.t("Показать JSON", "Show JSON")).clicked() {
                let mut json =
                    serde_json::to_value(routes::without_sources(&form.route)).unwrap_or_default();
                if let Some(m) = json.as_object_mut() {
                    for key in ["remote_url", "auto_update", "name"] {
                        m.remove(key);
                    }
                    m.insert(
                        "rules".into(),
                        serde_json::Value::Array(
                            form.route.rules.iter().map(routes::compact_rule).collect(),
                        ),
                    );
                }
                form.advanced = Some(format!("{json:#}"));
            }
        }
        if form.locked {
            if form.advanced.is_none()
                && let Some(id) = form.id
                && form
                    .original
                    .as_ref()
                    .is_some_and(|v| v.rule_set != form.route.rule_set)
                && c::primary(
                    ui,
                    l.t("Сохранить привязки файлов", "Save file bindings"),
                    "",
                )
                .clicked()
            {
                self.submit(Op::GetRoute { id }, Purpose::BindRoute(id));
            }
            c::caption(
                ui,
                l.t(
                    "Для изменений создайте локальную копию.",
                    "Make a local copy to edit these rules.",
                ),
            );
            if c::plain(ui, l.t("Создать копию", "Duplicate"), icon::COPY).clicked() {
                form.advanced = None;
                form.duplicate(l);
            }
            return false;
        }
        if form.id.is_some() && form.id == self.store.link.runtime.route_id {
            c::caption(
                ui,
                l.t(
                    "Для применения потребуется переподключение.",
                    "Reconnect to apply changes.",
                ),
            );
        }
        match dialog_buttons(ui, l, l.save(), !form.route.name.trim().is_empty(), false) {
            Decision::Cancel => true,
            Decision::Submit => {
                if let Some(id) = form.id
                    && self.current_route(id).ok() != form.original.as_ref()
                {
                    self.dialog_issue = Some(Issue::Conflict);
                    return false;
                }
                match form.build() {
                    Ok(route) => self.submit(
                        Op::SaveRoute {
                            id: form.id,
                            route: Box::new(route),
                        },
                        Purpose::SaveRoute,
                    ),
                    Err(e) => self.dialog_issue = Some(e),
                }
                false
            }
            _ => false,
        }
    }
    pub(super) fn save_binding(&mut self, id: Id, mut fresh: Box<dto::Route>) {
        let Some(Dialog::RouteForm(form)) = &self.dialog else {
            return;
        };
        // The list view deliberately omits remote_url. Re-read it only for
        // this update and preserve all remote properties on the wire.
        let source = fresh.remote_url.take();
        if form.id != Some(id)
            || form.original.as_ref() != Some(&fresh)
            || !form.locked
            || fresh.rule_set.len() != form.route.rule_set.len()
        {
            self.dialog_issue = Some(Issue::Conflict);
            return;
        }
        for (old, local) in fresh.rule_set.iter_mut().zip(&form.route.rule_set) {
            if old.tag != local.tag || old.origin != local.origin {
                self.dialog_issue = Some(Issue::Conflict);
                return;
            }
            old.file.clone_from(&local.file);
        }
        fresh.remote_url = source;
        self.submit(
            Op::SaveRoute {
                id: Some(id),
                route: fresh,
            },
            Purpose::SaveRoute,
        );
    }
    fn current_route(&self, id: Id) -> Checked<&dto::Route> {
        if self.store.route(id).is_none_or(|r| r.remote) {
            return Err(Issue::Conflict);
        }
        self.route_view
            .as_ref()
            .filter(|(key, r)| *key == id && !r.prevent_modifications)
            .map(|(_, r)| r.as_ref())
            .ok_or(Issue::Conflict)
    }

    pub(super) fn remove_rule(&mut self, id: Id, n: usize, original: &dto::Rule) {
        let Ok(route) = self.current_route(id) else {
            self.dialog_issue = Some(Issue::Conflict);
            return;
        };
        if route.rules.get(n) != Some(original) {
            self.dialog_issue = Some(Issue::Conflict);
            return;
        }
        if let Some(target) = Target::managed(original) {
            self.submit(
                Op::Exceptions {
                    route_ids: vec![id],
                    entries: vec![target.line()],
                    remove: true,
                },
                Purpose::Mutate,
            );
        } else {
            let mut route = route.clone();
            route.rules.remove(n);
            self.submit(
                Op::SaveRoute {
                    id: Some(id),
                    route: Box::new(route),
                },
                Purpose::SaveRoute,
            );
        }
    }
}

impl App {
    pub(super) fn rule_editor(&mut self, ui: &mut Ui, form: &mut RuleForm) -> bool {
        let l = self.prefs.lang;
        let title = if form.locked {
            l.t("Просмотр правила", "View rule")
        } else if form.index.is_none() {
            l.t("Новое правило", "New rule")
        } else {
            l.t("Изменить правило", "Edit rule")
        };
        if dialog_header(ui, l, title) {
            return true;
        }
        if let Some(text) = &mut form.advanced {
            if form.locked {
                ui.add(egui::Label::new(RichText::new(text.as_str()).monospace()).wrap());
                return c::plain(ui, l.close(), "").clicked();
            }
            c::multi(ui, l.t("Правило ядра (JSON)", "Core rule (JSON)"), text, 12);
            if form.index.is_none()
                && c::quiet(ui, l.t("Вернуться к полям", "Back to fields")).clicked()
            {
                form.advanced = None;
                self.dialog_issue = None;
            }
        } else {
            if !form.managed {
                c::input(
                    ui,
                    l.name(),
                    &mut form.name,
                    l.t("Необязательно", "Optional"),
                );
            }
            c::field_label(ui, l.t("Условие", "Condition"));
            c::combo(
                ui,
                "match",
                &mut form.field,
                &[
                    (
                        Field::Suffix,
                        l.t("Домен и поддомены", "Domain and subdomains"),
                    ),
                    (Field::Domain, l.t("Точный домен", "Exact domain")),
                    (Field::Keyword, l.t("Часть домена", "Domain keyword")),
                    (Field::Network, l.t("IP или подсеть", "IP or network")),
                    (Field::App, l.t("Путь к приложению", "Application path")),
                    (Field::Process, l.t("Имя процесса", "Process name")),
                    (Field::Set, l.t("Набор правил", "Rule set")),
                ],
                ui.available_width(),
            );
            let hint = match form.field {
                Field::Network => "192.168.0.0/16",
                Field::App => r"C:\Apps\Player\player.exe",
                Field::Process => "player.exe",
                Field::Keyword => "example",
                _ => "example.org",
            };
            if form.field == Field::Set {
                c::field_label(ui, l.t("Метка в этом маршруте", "Tag in this route"));
                let mut selected = None;
                let mut choices = vec![(None, l.t("Выберите набор", "Choose a rule set"))];
                if let Some((id, route)) = &self.route_view
                    && *id == form.route_id
                {
                    for set in &route.rule_set {
                        if set.tag == form.value {
                            selected = Some(set.tag.as_str());
                        }
                        choices.push((Some(set.tag.as_str()), set.tag.as_str()));
                    }
                }
                if choices.len() == 1 {
                    c::caption(
                        ui,
                        l.t(
                            "Сначала добавьте набор в параметрах маршрута.",
                            "Attach a rule set in the routing profile settings first.",
                        ),
                    );
                    form.value.clear();
                } else {
                    c::combo(
                        ui,
                        "rule-tag",
                        &mut selected,
                        &choices,
                        ui.available_width(),
                    );
                    form.value = selected.unwrap_or_default().to_owned();
                }
            } else {
                c::input(ui, l.t("Значение", "Value"), &mut form.value, hint);
            }
            self.target_combo(ui, &mut form.target, l.t("Действие", "Action"));
            if c::quiet(ui, l.t("Открыть JSON", "Edit JSON")).clicked() {
                let rule = if form.value.is_empty() {
                    Ok(dto::Rule {
                        kind: "custom".into(),
                        outbound: Some(form.target),
                        ..Default::default()
                    })
                } else {
                    form.build()
                };
                match rule {
                    Ok(rule) => {
                        form.advanced = Some(format!("{:#}", routes::compact_rule(&rule)));
                        self.dialog_issue = None;
                    }
                    Err(e) => self.dialog_issue = Some(e),
                }
            }
        }
        if form.index.is_none() {
            c::caption(
                ui,
                l.t(
                    "Новое правило будет последним в списке.",
                    "The new rule goes at the end of the list.",
                ),
            );
        }
        match dialog_buttons(
            ui,
            l,
            l.save(),
            form.advanced.is_some() || !form.value.trim().is_empty(),
            false,
        ) {
            Decision::Cancel => true,
            Decision::Submit => {
                let result = (|| {
                    let rule = form.build()?;
                    let mut route = self.current_route(form.route_id)?.clone();
                    if let Some(index) = form.index {
                        if route.rules.get(index) != form.original.as_ref() {
                            return Err(Issue::Conflict);
                        }
                        route.rules[index] = rule;
                    } else {
                        if route.rules.len() >= dto::MAX_RULES {
                            return Err(Issue::TooLarge);
                        }
                        route.rules.push(rule);
                    }
                    Ok(route)
                })();
                match result {
                    Ok(route) => self.submit(
                        Op::SaveRoute {
                            id: Some(form.route_id),
                            route: Box::new(route),
                        },
                        Purpose::SaveRoute,
                    ),
                    Err(e) => self.dialog_issue = Some(e),
                }
                false
            }
            _ => false,
        }
    }

    pub(super) fn inspect_editor(&mut self, ui: &mut Ui, form: &mut Inspector) -> bool {
        let l = self.prefs.lang;
        if dialog_header(ui, l, l.t("Проверить маршрут", "Inspect route")) {
            return true;
        }
        let mut changed = c::input(
            ui,
            l.t("Домен, IP или приложение", "Domain, IP or application"),
            &mut form.text,
            "example.org",
        )
        .changed();
        ui.columns(3, |cols| {
            changed |= c::input(&mut cols[0], l.t("Порт", "Port"), &mut form.port, "443").changed();
            changed |= c::input(
                &mut cols[1],
                l.t("Протокол", "Protocol"),
                &mut form.protocol,
                "tls",
            )
            .changed();
            c::field_label(&mut cols[2], l.t("Сеть", "Network"));
            let w = cols[2].available_width();
            changed |= c::combo(
                &mut cols[2],
                "network",
                &mut form.network,
                &[
                    (None, l.t("Любая", "Any")),
                    (Some("tcp"), "TCP"),
                    (Some("udp"), "UDP"),
                ],
                w,
            );
        });
        if changed {
            form.result = None;
            self.dialog_issue = None;
        }
        ui.add_space(4.);
        if c::primary(ui, l.t("Проверить", "Inspect"), icon::MAGNIFYING_GLASS).clicked() {
            match form.probe() {
                Ok(probe) => self.submit(
                    Op::Explain {
                        route_id: form.id,
                        probe: Box::new(probe),
                    },
                    Purpose::Explain,
                ),
                Err(e) => self.dialog_issue = Some(e),
            }
        }
        if let Some(result) = &form.result {
            ui.add_space(6.);
            c::rule(ui);
            let label = outcome(l, &self.store, result.action, result.target);
            c::section(ui, &label);
            if let Some(n) = result.index {
                let name = self
                    .route_view
                    .as_ref()
                    .and_then(|(id, r)| (*id == form.id).then(|| r.rules.get(n)).flatten())
                    .map(|r| rule_text(l, r).0)
                    .unwrap_or_default();
                c::secondary(
                    ui,
                    format!("{} {}   ·   {name}", l.t("Правило", "Rule"), n + 1),
                );
            } else if result.target.is_some() {
                c::secondary(ui, l.t("Выход по умолчанию", "Default outbound"));
            }
            if !result.conditional.is_empty() {
                let indexes = result
                    .conditional
                    .iter()
                    .map(|i| (i + 1).to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                ui.colored_label(
                    Palette::get(ui).warning,
                    format!(
                        "{}  {indexes}",
                        l.t(
                            "Не хватает данных для проверки правил",
                            "Missing context for rules"
                        )
                    ),
                );
            }
        } else {
            c::caption(
                ui,
                l.t(
                    "Ядро проверит условия без подключения к сайту.",
                    "The core checks the rules without visiting the site.",
                ),
            );
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn editing_a_quick_rule_retains_safe_removal_identity() {
        let old = Target::site("example.org")
            .unwrap()
            .for_rule(dto::Target::DIRECT, true);
        let mut form = RuleForm::new(5, Some(1), Some(&old), false);
        form.value = "example.net".into();
        assert_eq!(
            Target::managed(&form.build().unwrap()),
            Some(Target::Suffix("example.net".into()))
        );
        form.target = dto::Target::BLOCK;
        assert_eq!(form.build().unwrap().action, dto::Action::Reject);
        assert!(Target::managed(&form.build().unwrap()).is_none());
    }
    #[test]
    fn asset_urls_survive_field_edits_but_stay_out_of_json_and_exports() {
        let route = dto::Route {
            name: "Work".into(),
            rule_set: vec![dto::RuleSet {
                file: "sites.srs".into(),
                tag: "sites".into(),
                origin: Some(dto::Secret(
                    "https://example.org/files?token=private-test".into(),
                )),
            }],
            ..Default::default()
        };
        let visible = serde_json::to_string(&routes::without_sources(&route)).unwrap();
        assert!(!visible.contains("private-test"));
        let mut draft = RouteForm::new(1, &route, false);
        draft.advanced = Some(visible);
        let updated = draft.build().unwrap();
        assert_eq!(updated.rule_set, route.rule_set);
        let document = routes::Document::from_route(&updated).unwrap();
        assert!(!document.pretty().contains("private-test"));
        assert!(!document.pretty().contains("origin"));
        draft.advanced = Some(serde_json::to_string(&route).unwrap());
        assert!(matches!(draft.build(), Err(Issue::InvalidRoute)));
    }
    #[test]
    fn local_copy_never_inherits_remote_updates() {
        let route = dto::Route {
            name: "Managed".into(),
            remote_url: Some(dto::Secret("https://example.org/list".into())),
            auto_update: true,
            prevent_modifications: true,
            ..Default::default()
        };
        let mut draft = RouteForm::new(1, &route, true);
        draft.duplicate(Lang::En);
        let copy = draft.build().unwrap();
        assert!(
            draft.id.is_none()
                && copy.remote_url.is_none()
                && !copy.auto_update
                && !copy.prevent_modifications
        );
    }
}
