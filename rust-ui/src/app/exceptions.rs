use super::*;
use crate::routes::Target;
use std::collections::BTreeMap;
use zeroize::Zeroize;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Kind {
    #[default]
    Site,
    App,
    Process,
}

#[derive(Default)]
pub(super) struct Exceptions {
    kind: Kind,
    input: String,
    exact: bool,
    routes: BTreeSet<Id>,
    candidates: BTreeMap<String, bool>,
    preview: Vec<Target>,
    expanded: bool,
    blocked: u32,
    coverage: BTreeMap<Id, Coverage>,
    reading: Option<(u64, Id)>,
}

#[derive(Default)]
struct Coverage {
    locked: bool,
    exact: BTreeSet<String>,
    suffix: BTreeSet<String>,
    networks: Vec<ipnet::IpNet>,
}

impl Coverage {
    fn for_route(route: &dto::Route) -> Self {
        let mut index = Self {
            locked: route.prevent_modifications || route.remote_url.is_some(),
            ..Default::default()
        };
        for rule in &route.rules {
            if rule.outbound != Some(dto::Target::DIRECT)
                || rule.action != dto::Action::Route
                || rule.invert
                || rule.mode.is_some()
            {
                continue;
            }
            let mut rest = rule.clone();
            rest.name.clear();
            rest.kind.clear();
            rest.outbound = None;
            let mut candidates = Vec::new();
            let app = std::mem::take(&mut rest.process_path);
            let process = std::mem::take(&mut rest.process_name);
            if !app.is_empty() || !process.is_empty() {
                if !app.is_empty() && !process.is_empty() {
                    continue;
                }
                candidates.extend(app.into_iter().map(Target::App));
                candidates.extend(process.into_iter().map(Target::Process));
            } else {
                candidates.extend(
                    std::mem::take(&mut rest.domain)
                        .into_iter()
                        .map(Target::Domain),
                );
                candidates.extend(
                    std::mem::take(&mut rest.domain_suffix)
                        .into_iter()
                        .map(Target::Suffix),
                );
                candidates.extend(
                    std::mem::take(&mut rest.ip_cidr)
                        .into_iter()
                        .map(Target::Network),
                );
                rest.domain_keyword.clear();
                rest.domain_regex.clear();
                rest.rule_set.clear();
            }
            if rest != dto::Rule::default() {
                continue;
            }
            for target in candidates {
                match target {
                    Target::Suffix(domain) => {
                        index
                            .suffix
                            .insert(domain.trim_start_matches('.').to_ascii_lowercase());
                    }
                    Target::Network(net) => index.networks.push(net),
                    other => {
                        index
                            .exact
                            .insert(other.line().replace('\\', "/").to_ascii_lowercase());
                    }
                }
            }
        }
        index
    }
    fn contains(&self, target: &Target) -> bool {
        if let Target::Network(net) = target {
            return self.networks.iter().any(|n| n.contains(net));
        }
        if let Target::Suffix(host) | Target::Domain(host) = target {
            let mut suffix = host.as_str();
            loop {
                if self.suffix.contains(suffix) {
                    return true;
                }
                let Some((_, next)) = suffix.split_once('.') else {
                    break;
                };
                suffix = next;
            }
        }
        self.exact
            .contains(&target.line().replace('\\', "/").to_ascii_lowercase())
    }
}

impl Drop for Exceptions {
    fn drop(&mut self) {
        self.input.zeroize();
    }
}

impl Exceptions {
    fn parse(&self) -> Checked<Vec<Target>> {
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        for line in self.input.lines().map(str::trim).filter(|s| !s.is_empty()) {
            let target = match self.kind {
                Kind::Site if self.exact => {
                    let target = Target::inspect(line)?;
                    if !matches!(target, Target::Domain(_) | Target::Network(_)) {
                        return Err(Issue::Address);
                    }
                    target
                }
                Kind::Site => Target::site(line)?,
                Kind::App => Target::App(validation::application(line)?),
                Kind::Process => {
                    if line.contains(['\\', '/', ':', '*', '?'])
                        || !line.to_lowercase().ends_with(".exe")
                    {
                        return Err(Issue::Application);
                    }
                    Target::Process(validation::name(line)?)
                }
            };
            if seen.insert(target.line()) {
                entries.push(target);
            }
            if entries.len() > 256 {
                return Err(Issue::TooLarge);
            }
        }
        for (host, yes) in &self.candidates {
            if *yes {
                let target = Target::Domain(validation::host(host)?);
                if seen.insert(target.line()) {
                    entries.push(target);
                }
            }
        }
        if entries.len() > 256 {
            return Err(Issue::TooLarge);
        }
        if entries.is_empty() {
            return Err(Issue::EmptySelection);
        }
        Ok(entries)
    }
    fn candidate(&mut self, host: &str) {
        if self.candidates.len() < 256
            && let Ok(host) = validation::host(host)
            && host.parse::<std::net::IpAddr>().is_err()
        {
            self.candidates.entry(host).or_insert(false);
        }
    }
    #[cfg(test)]
    pub(super) fn seed_candidate_only(&mut self, host: &str) {
        self.input.clear();
        self.expanded = true;
        self.candidates.insert(host.into(), true);
        self.preview = self.parse().unwrap_or_default();
    }
}

impl App {
    pub(super) fn coverage_failed(&mut self, token: u64, issue: Issue) {
        if let Some(Dialog::Exception(form)) = &mut self.dialog
            && let Some((id, route)) = form.reading
            && id == token
        {
            form.reading = None;
            form.routes.remove(&route);
            self.dialog_issue = Some(issue);
        }
    }
    pub(super) fn coverage_ready(&mut self, token: u64, id: Id, route: &dto::Route) {
        if let Some(Dialog::Exception(form)) = &mut self.dialog
            && form.reading == Some((token, id))
        {
            form.reading = None;
            let coverage = Coverage::for_route(route);
            if coverage.locked {
                form.routes.remove(&id);
            }
            form.coverage.insert(id, coverage);
        }
    }
    pub(super) fn route_locked(&self, id: Id) -> bool {
        self.route_view
            .as_ref()
            .is_some_and(|(key, route)| *key == id && route.prevent_modifications)
    }
    pub(super) fn exception(&mut self, selected: Option<Id>, input: Option<String>) {
        let id = selected.or(self.store.link.desired.route_id);
        let mutable = |r: &&dto::RouteInfo| !r.remote;
        let route = id
            .and_then(|id| self.store.route(id))
            .filter(mutable)
            .or_else(|| self.store.routes.iter().find(mutable));
        let mut form = Exceptions::default();
        if let Some(route) = route
            && !self.route_locked(route.id)
        {
            form.routes.insert(route.id);
        }
        if let Some(input) = input {
            if validation::application(&input).is_ok() {
                form.kind = Kind::App;
            } else if input.to_lowercase().ends_with(".exe") {
                form.kind = Kind::Process;
            }
            form.input = input;
            form.preview = form.parse().unwrap_or_default();
        }
        self.show(Dialog::Exception(Box::new(form)));
    }

    pub(super) fn extra_input(&mut self, data: dto::Secret, dest: Destination) {
        if dest == Destination::Otp {
            self.show(Dialog::Confirm(Confirm::ImportOtp(data)));
        } else if let Some(Dialog::Exception(form)) = &mut self.dialog {
            match dest {
                Destination::Application => {
                    form.kind = Kind::App;
                    if !form.input.is_empty() {
                        form.input.push('\n');
                    }
                    form.input.push_str(&data.0);
                }
                Destination::Har => {
                    for host in data.0.lines() {
                        form.candidate(host);
                    }
                }
                _ => {}
            }
            form.preview = form.parse().unwrap_or_default();
        }
    }

    pub(super) fn accept_capture(&mut self, capture: dto::Capture) {
        if self.capturing.as_deref() != Some(&capture.site) {
            return;
        }
        if let Some(Dialog::Exception(form)) = &mut self.dialog {
            form.blocked = capture.blocked;
            for event in capture.events {
                form.candidate(&event.host);
            }
            for host in capture.observed {
                form.candidate(&host);
            }
        }
    }
    pub(super) fn end_capture(&mut self) {
        if self.capturing.take().is_some() && self.store.link.ready() {
            self.store.queue(
                Op::Capture {
                    enabled: false,
                    site: None,
                },
                Purpose::Capture,
            );
        }
    }
    pub(super) fn exception_editor(&mut self, ui: &mut Ui, form: &mut Exceptions) -> bool {
        let l = self.prefs.lang;
        let p = Palette::get(ui);
        if ui.ctx().content_rect().height() < 600. {
            ui.spacing_mut().item_spacing.y = 3.;
        }
        if dialog_header(ui, l, l.exception()) {
            return true;
        }
        let previous = form.kind;
        c::line(ui, 34., |ui| {
            for (kind, label) in [
                (Kind::Site, l.t("Сайт или IP", "Site or IP")),
                (Kind::App, l.t("Приложение", "Application")),
                (Kind::Process, l.t("Процесс", "Process")),
            ] {
                c::choice(ui, &mut form.kind, kind, label);
            }
        });
        if form.kind != previous {
            form.input.zeroize();
            form.preview.clear();
            form.candidates.clear();
            self.end_capture();
            self.dialog_issue = None;
        }
        let label = match form.kind {
            Kind::Site => l.t("Адреса по одному в строке", "Addresses, one per line"),
            Kind::App => l.t("Полный путь к приложению", "Full application path"),
            Kind::Process => l.t(
                "Имя процесса с расширением .exe",
                "Process name ending in .exe",
            ),
        };
        let hint = match form.kind {
            Kind::Site => "example.org\n192.168.0.0/16",
            Kind::App => r"C:\Apps\Player\player.exe",
            Kind::Process => "player.exe",
        };
        let name = c::field_label(ui, label);
        let mut changed = ui
            .add(
                egui::TextEdit::multiline(&mut form.input)
                    .desired_width(ui.available_width())
                    .desired_rows(2)
                    .margin(egui::Margin::same(8))
                    .char_limit(32768)
                    .hint_text(hint),
            )
            .labelled_by(name.id)
            .changed();
        match form.kind {
            Kind::Site => {
                changed |= c::checkbox(
                    ui,
                    &mut form.exact,
                    l.t(
                        "Только указанный узел, без поддоменов",
                        "Exact host only, without subdomains",
                    ),
                )
                .changed();
                if changed {
                    self.end_capture();
                    form.candidates.clear();
                    form.blocked = 0;
                }
                if c::button(
                    ui,
                    l.t("Связанные домены", "Related domains"),
                    if form.expanded {
                        icon::CARET_UP
                    } else {
                        icon::CARET_DOWN
                    },
                    c::Kind::Quiet,
                )
                .clicked()
                {
                    form.expanded = !form.expanded;
                    if !form.expanded {
                        self.end_capture();
                    }
                }
                if form.expanded {
                    c::caption(ui,l.t("Выберите нужные домены из событий ядра или файла HAR. Полные адреса запросов в правила не попадут.",
                        "Choose domains from core events or a HAR file. Full request URLs stay out of the rules."));
                    c::line(ui, 34., |ui| {
                        let enabled = self.capturing.is_some();
                        ui.add_enabled_ui(
                            self.store.link.running() && !self.store.pending(Purpose::Capture),
                            |ui| {
                                if c::plain(
                                    ui,
                                    if enabled {
                                        l.t("Остановить", "Stop")
                                    } else {
                                        l.t("Наблюдать", "Observe")
                                    },
                                    if enabled { icon::STOP } else { icon::PULSE },
                                )
                                .clicked()
                                {
                                    if enabled {
                                        self.end_capture();
                                    } else if let Some(first) =
                                        form.input.lines().map(str::trim).find(|s| !s.is_empty())
                                        && let Ok(Target::Suffix(site)) = Target::site(first)
                                    {
                                        self.capturing = Some(site.clone());
                                        self.store.queue(
                                            Op::Capture {
                                                enabled: true,
                                                site: Some(site),
                                            },
                                            Purpose::Capture,
                                        );
                                    } else {
                                        self.dialog_issue = Some(Issue::Address);
                                    }
                                }
                            },
                        );
                        if c::plain(ui, l.t("Открыть HAR", "Open HAR"), icon::FILE_PLUS).clicked()
                        {
                            self.file(ui.ctx(), FileJob::Read(None, Destination::Har));
                        }
                        if form.blocked > 0 {
                            c::caption(
                                ui,
                                format!("{}  {}", l.t("Блокировок", "Blocked"), form.blocked),
                            );
                        }
                    });
                    if !self.store.link.running() {
                        c::caption(
                            ui,
                            l.t(
                                "Для наблюдения подключитесь к серверу.",
                                "Connect to a server to observe requests.",
                            ),
                        );
                    }
                    if !form.candidates.is_empty() {
                        ScrollArea::vertical()
                            .id_salt("hosts")
                            .max_height(120.)
                            .show(ui, |ui| {
                                for (host, checked) in &mut form.candidates {
                                    changed |= c::checkbox(ui, checked, host).changed();
                                }
                            });
                    }
                }
            }
            Kind::App => {
                if c::plain(ui, l.t("Выбрать файл", "Choose file"), icon::FOLDER_OPEN).clicked()
                {
                    self.file(ui.ctx(), FileJob::Read(None, Destination::Application));
                }
            }
            Kind::Process => {
                c::caption(
                    ui,
                    l.t(
                        "Правило действует на все процессы с таким именем.",
                        "The rule applies to all processes with this name.",
                    ),
                );
            }
        }
        if changed {
            form.preview = form.parse().unwrap_or_default();
            self.dialog_issue = None;
        }
        if form.reading.is_none()
            && self.store.link.ready()
            && let Some(id) = form
                .routes
                .iter()
                .copied()
                .find(|id| !form.coverage.contains_key(id))
        {
            if let Some((key, route)) = &self.route_view
                && *key == id
            {
                form.coverage.insert(id, Coverage::for_route(route));
            } else {
                form.reading = Some((
                    self.store.queue(Op::GetRoute { id }, Purpose::Coverage(id)),
                    id,
                ));
            }
        }
        if !form.preview.is_empty() {
            c::field_label(ui, l.t("Пойдут напрямую", "Direct connections"));
            ScrollArea::vertical()
                .id_salt("targets")
                .max_height(82.)
                .show(ui, |ui| {
                    for entry in &form.preview {
                        let label = match entry {
                            Target::Suffix(s) => {
                                format!("{s} {}", l.t("и поддомены", "and subdomains"))
                            }
                            _ => entry.value(),
                        };
                        ui.colored_label(p.tint, label);
                    }
                });
        }
        c::field_label(ui, l.t("Профили маршрутизации", "Routing profiles"));
        ScrollArea::vertical()
            .id_salt("apply_to")
            .max_height(115.)
            .show(ui, |ui| {
                for route in &self.store.routes {
                    let mut selected = form.routes.contains(&route.id);
                    let index = form.coverage.get(&route.id);
                    let locked = route.remote
                        || self.route_locked(route.id)
                        || index.is_some_and(|idx| idx.locked);
                    let covered = selected
                        && !form.preview.is_empty()
                        && index.is_some_and(|idx| form.preview.iter().all(|t| idx.contains(t)));
                    c::line(ui, 30., |ui| {
                        if ui
                            .add_enabled_ui(!locked, |ui| {
                                c::checkbox(ui, &mut selected, &route.name)
                            })
                            .inner
                            .changed()
                        {
                            if selected {
                                form.routes.insert(route.id);
                            } else {
                                form.routes.remove(&route.id);
                            }
                        }
                        if locked {
                            c::caption(ui, l.t("Только чтение", "Read only"));
                        } else if covered {
                            c::caption(
                                ui,
                                l.t("Прямое правило уже есть", "Direct rule already exists"),
                            );
                        } else if self.store.link.desired.route_id == Some(route.id) {
                            c::caption(ui, l.t("Для подключения", "Connection route"));
                        }
                    });
                }
            });
        if self
            .store
            .link
            .runtime
            .route_id
            .is_some_and(|id| form.routes.contains(&id))
        {
            c::caption(
                ui,
                l.t(
                    "Изменения вступят в силу после переподключения.",
                    "Reconnect to apply these changes.",
                ),
            );
        }
        let duplicate = !form.preview.is_empty()
            && form.routes.iter().all(|id| {
                form.coverage
                    .get(id)
                    .is_some_and(|idx| form.preview.iter().all(|t| idx.contains(t)))
            });
        let valid = !duplicate
            && form.routes.len() <= 64
            && !form.routes.is_empty()
            && form.routes.iter().all(|&id| {
                self.store.route(id).is_some_and(|r| !r.remote)
                    && !self.route_locked(id)
                    && form.coverage.get(&id).is_some_and(|c| !c.locked)
            })
            && !form.preview.is_empty();
        match dialog_buttons(ui, l, l.add(), valid, false) {
            Decision::Cancel => true,
            Decision::Submit => {
                match form.parse() {
                    Ok(targets) => {
                        self.end_capture();
                        self.submit(
                            Op::Exceptions {
                                route_ids: form.routes.iter().copied().collect(),
                                entries: targets.iter().map(Target::line).collect(),
                                remove: false,
                            },
                            Purpose::Mutate,
                        );
                    }
                    Err(e) => self.dialog_issue = Some(e),
                }
                false
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coverage_keeps_network_direction_and_ignores_conditional_rules() {
        let rule = |s| Target::site(s).unwrap().for_rule(dto::Target::DIRECT, true);
        let mut conditional = rule("other.net");
        conditional.port.push(443);
        let route = dto::Route {
            rules: vec![rule("10.0.0.0/8"), rule("example.org"), conditional],
            ..Default::default()
        };
        let index = Coverage::for_route(&route);
        assert!(index.contains(&Target::site("10.10.1.0/24").unwrap()));
        assert!(!index.contains(&Target::site("10.0.0.0/7").unwrap()));
        assert!(index.contains(&Target::inspect("cdn.example.org").unwrap()));
        assert!(!index.contains(&Target::inspect("notexample.org").unwrap()));
        assert!(!index.contains(&Target::site("other.net").unwrap()));
    }
    #[test]
    fn normalize_deduplicate_and_require_explicit_candidate_selection() {
        let mut f = Exceptions::default();
        f.input = "https://video.example.org/a?token=test\nexample.org".into();
        f.candidate("cdn.example.net");
        assert_eq!(f.parse().unwrap(), [Target::Suffix("example.org".into())]);
        f.candidates.insert("cdn.example.net".into(), true);
        assert_eq!(f.parse().unwrap().len(), 2);
        f.exact = true;
        assert_eq!(f.parse().unwrap().len(), 3);
        f.input = "192.168.0.1/66".into();
        assert!(f.parse().is_err());
    }
}
