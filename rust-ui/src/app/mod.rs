//! Single-window application. Views describe intent. Only the store dispatches
//! requests and only the core can confirm network state.
mod activity;
mod archive;
mod backups;
mod catalog;
mod credentials;
mod dialogs;
mod editors;
mod exceptions;
mod groups;
mod home;
mod navigation;
mod preview;
mod route_import;
mod routing;
mod rule_editor;
mod rule_sets;
mod selector;
mod settings;
#[cfg(test)]
mod tests;
mod traffic;
mod transfer;

use crate::{
    core_client::{Backend, Client, Command as Op, Event, Reply, WireLevel, dto},
    design::{
        components as c,
        themes::{self, CornerStyle, CustomThemeFile, Density, ThemeRuntime, ThemeWatcher},
        tokens::{self, Appearance, Palette, body, icon_font, layout, medium, size},
    },
    files::{self, Clipboard, Destination, FileJob, FileResult, Files},
    i18n::{self, Lang},
    journal::Journal,
    model::{Entry, Id, Level, Start},
    platform::{self, Action, MenuState, Shell},
    preferences::{Options, Preferences},
    search::{Filter, ProfileIndex},
    state::{Effect, Phase, Purpose, Store},
    validation::{self, Checked, Issue},
};
use dialogs::{Confirm, Decision, Dialog, Picker, dialog_buttons, dialog_header};
use eframe::egui::{
    self, Align, Align2, Color32, Context, FontId, Layout, Rect, RichText, ScrollArea, Sense,
    Stroke, Ui, ViewportCommand as Window, pos2, vec2,
};
use egui_phosphor::regular as icon;
use navigation::Page;
use std::{
    cell::Cell,
    collections::BTreeSet,
    path::PathBuf,
    rc::Rc,
    time::{Duration, Instant},
};

pub fn run() -> eframe::Result {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", crate::preferences::USAGE);
        return Ok(());
    }
    let options = Options::parse(args).map_err(|msg| eframe::Error::AppCreation(msg.into()))?;
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("ThroneNext")
        .with_inner_size(layout::INITIAL)
        .with_min_inner_size(layout::MIN)
        .with_app_id("ThroneNext-UI")
        .with_drag_and_drop(true);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(platform::LOGO) {
        viewport = viewport.with_icon(icon);
    }
    let native = eframe::NativeOptions {
        viewport,
        persist_window: false,
        dithering: false,
        ..Default::default()
    };
    let hidden = Rc::new(Cell::new(false));
    let visibility = hidden.clone();
    let create: eframe::AppCreator<'_> =
        Box::new(move |cc| Ok(Box::new(App::new(&cc.egui_ctx, options, visibility))));
    #[cfg(windows)]
    return platform::event_loop::run(native, create, hidden);
    #[cfg(not(windows))]
    eframe::run_native("ThroneNext", native, create)
}

#[derive(Clone, PartialEq, Eq)]
struct StyleKey {
    lang: Lang,
    theme: Appearance,
    preset: String,
    accent: Option<String>,
    density: Density,
    font_scale: u16,
    corner_style: CornerStyle,
    reduce_motion: bool,
    custom_rev: usize,
}

impl StyleKey {
    fn from_prefs(prefs: &Preferences, custom_rev: usize) -> Self {
        Self {
            lang: prefs.lang,
            theme: prefs.theme,
            preset: prefs.theme_preset.clone(),
            accent: prefs.accent_override.clone(),
            density: prefs.density,
            font_scale: prefs.font_scale,
            corner_style: prefs.corner_style,
            reduce_motion: prefs.reduce_motion,
            custom_rev,
        }
    }
}

struct App {
    backend: Backend,
    client: Option<Client>,
    store: Store,
    prefs: Preferences,
    prefs_path: Option<PathBuf>,
    custom_themes: Vec<CustomThemeFile>,
    custom_rev: usize,
    theme_watcher: ThemeWatcher,
    applied: StyleKey,
    shell: Shell,
    files: Files,
    file_origin: u64,
    clipboard: Clipboard,
    logo: egui::TextureHandle,
    page: Page,
    dialog: Option<Dialog>,
    dialog_id: u64,
    dialog_issue: Option<Issue>,
    waiting: Option<u64>,
    notice: Option<(String, Instant)>,
    hidden: Rc<Cell<bool>>,
    exiting: bool,
    quit_requested: bool,
    next_tick: Instant,
    log: Journal,
    activity: activity::Activity,
    settings: settings::SettingsView,
    catalog: catalog::Catalog,
    capturing: Option<String>,
    route_view: Option<(Id, Box<dto::Route>)>,
    routing: routing::Routing,
    pause_question: Option<(Op, Purpose)>,
    preview: Option<preview::Preview>,
}

impl App {
    fn new(ctx: &Context, options: Options, hidden: Rc<Cell<bool>>) -> Self {
        let mut prefs_path = options.file();
        let mut store = Store::default();
        let mut prefs = Preferences::load(prefs_path.as_deref()).unwrap_or_else(|issue| {
            // Keep the unreadable file intact.
            prefs_path = None;
            store.issue = Some(issue);
            Preferences::default()
        });
        if let Some(lang) = options.lang {
            prefs.lang = lang;
        }
        if let Some(theme) = options.theme {
            prefs.theme_preset = theme;
        }
        if options.preview.is_some() {
            prefs.reduce_motion = true;
        }
        let custom_themes = themes::load_custom_themes(
            prefs_path
                .as_deref()
                .and_then(|p| p.parent())
                .map(|d| d.join("themes"))
                .as_deref(),
        );
        themes::sync_appearance_base(&mut prefs, &custom_themes);
        tokens::install_fonts(ctx);
        let (light, dark, forced_dark) = themes::resolve_theme_pair(&prefs, &custom_themes);
        let runtime = ThemeRuntime::from_parts(
            light,
            dark,
            forced_dark,
            prefs.density,
            prefs.corner_style,
            prefs.font_scale,
        );
        tokens::install_runtime(ctx, prefs.theme, runtime, prefs.reduce_motion);
        let mut theme_watcher = ThemeWatcher::default();
        let themes_dir = prefs_path
            .as_deref()
            .and_then(|p| p.parent())
            .map(|d| d.join("themes"));
        theme_watcher.seed(prefs_path.as_deref(), themes_dir.as_deref());
        let logo = image::load_from_memory(platform::LOGO)
            .map(|img| {
                let rgba = img
                    .resize_exact(96, 96, image::imageops::FilterType::Lanczos3)
                    .to_rgba8();
                egui::ColorImage::from_rgba_unmultiplied([96, 96], &rgba)
            })
            .unwrap_or_else(|_| egui::ColorImage::filled([96, 96], Color32::TRANSPARENT));
        let logo = ctx.load_texture("ThroneNext", logo, egui::TextureOptions::LINEAR);
        let mut shell = Shell::new(ctx, options.no_tray);
        if let Err(e) = shell.keys(prefs.hotkeys) {
            prefs.hotkeys = false;
            store.issue = Some(e);
        }
        let mut settings = settings::SettingsView::default();
        settings.theme_editor.accent_input = prefs.accent_override.clone().unwrap_or_default();
        let mut app = Self {
            backend: options.backend,
            client: None,
            store,
            applied: StyleKey::from_prefs(&prefs, 0),
            log: Journal::new(prefs.log_limit),
            activity: activity::Activity::default(),
            settings,
            catalog: catalog::Catalog::default(),
            prefs,
            prefs_path,
            custom_themes,
            custom_rev: 0,
            theme_watcher,
            shell,
            files: Files::default(),
            file_origin: 0,
            clipboard: Clipboard::default(),
            logo,
            page: Page::Home,
            dialog: None,
            dialog_id: 0,
            capturing: None,
            route_view: None,
            routing: routing::Routing::default(),
            pause_question: None,
            dialog_issue: None,
            waiting: None,
            notice: None,
            hidden,
            exiting: false,
            quit_requested: false,
            next_tick: Instant::now(),
            preview: options.preview.map(preview::Preview::new),
        };
        app.set_title(ctx);
        app.open(ctx);
        app
    }

    fn set_title(&self, ctx: &Context) {
        let title = if self.backend.demo() {
            format!("ThroneNext · {}", self.prefs.lang.demo())
        } else {
            "ThroneNext".into()
        };
        ctx.send_viewport_cmd(Window::Title(title));
    }

    fn open(&mut self, ctx: &Context) {
        self.store.link.selected = self.prefs.selected;
        self.store.link.desired.route_id = self.prefs.route;
        self.store.favorites.clone_from(&self.prefs.favorites);
        let wake = ctx.clone();
        match self.backend.open(move || wake.request_repaint()) {
            Ok(client) => {
                self.client = Some(client);
                self.store.start();
            }
            Err(e) => self.store.offline(e),
        }
    }

    fn reconnect(&mut self, ctx: &Context) {
        if self.store.link.phase == Phase::Offline {
            // Request ids and snapshot versions are scoped to a single peer.
            // Retain preferences but never resolve old ids against the new peer.
            self.client = None;
            self.dismiss();
            if self.store.catalog_version > 0 {
                self.prefs.favorites.clone_from(&self.store.favorites);
                self.prefs.selected = self.store.link.selected;
                self.prefs.route = self.store.link.desired.route_id;
            }
            self.store = Store::default();
            self.catalog = catalog::Catalog::default();
            self.routing = routing::Routing::default();
            self.route_view = None;
            self.settings = settings::SettingsView::default();
            self.capturing = None;
            self.activity = activity::Activity::default();
            self.notice = None;
            self.go(Page::Home);
            self.open(ctx);
        }
    }

    fn mask_secrets(&mut self) {
        self.mask_network_credentials();
        match self.dialog.as_mut() {
            Some(
                Dialog::Keys(..) | Dialog::OtpCode(_) | Dialog::Export(_) | Dialog::Archive(_),
            ) => self.dismiss(),
            Some(Dialog::Group(form)) => form.reveal = false,
            Some(Dialog::Profile(form)) => form.reveal = false,
            Some(Dialog::Import(form)) => form.reveal = false,
            Some(Dialog::RouteImport(form)) => form.reveal = false,
            Some(Dialog::RuleSets(form)) => form.reveal = false,
            Some(Dialog::OtpNew(form)) => form.reveal = false,
            _ => {}
        }
    }

    fn flash(&mut self, text: impl Into<String>) {
        self.notice = Some((text.into(), Instant::now() + Duration::from_secs(3)));
    }
    fn report(&mut self, issue: Issue) {
        if issue == Issue::Cancelled {
            return;
        }
        if self.dialog.is_some() {
            self.dialog_issue = Some(issue);
        } else {
            self.store.issue = Some(issue);
        }
    }
    fn show_window(&mut self, ctx: &Context) {
        self.hidden.set(false);
        ctx.send_viewport_cmd(Window::Visible(true));
        ctx.send_viewport_cmd(Window::Minimized(false));
        ctx.send_viewport_cmd(Window::Focus);
    }
    fn unsaved(&self) -> bool {
        self.settings
            .draft
            .as_ref()
            .is_some_and(settings::Draft::changed)
            || matches!(
                self.dialog,
                Some(
                    Dialog::Answer(_)
                        | Dialog::Profile(_)
                        | Dialog::Group(_)
                        | Dialog::RouteForm(_)
                        | Dialog::Rule(_)
                        | Dialog::Import(_)
                        | Dialog::RouteImport(_)
                        | Dialog::Exception(_)
                        | Dialog::OtpNew(_)
                )
            )
    }
    fn close(&mut self, ctx: &Context) {
        if self.store.link.phase == Phase::Closing {
            return;
        }
        if self.unsaved() || (self.store.link.running() && !self.backend.demo()) {
            self.show_window(ctx);
            egui::Popup::close_all(ctx);
            self.quit_requested = true;
        } else {
            self.store.shutdown();
        }
    }

    fn request_start(&mut self, plan: Start) {
        self.store.issue = None;
        if let Err(e) = self.store.connect(plan) {
            self.store.issue = Some(e);
        }
    }
    fn toggle(&mut self, ctx: &Context) {
        if self.store.link.phase == Phase::Offline {
            self.reconnect(ctx);
            return;
        }
        if !self.store.link.ready() {
            return;
        }
        if self.store.link.running() {
            self.store.issue = self.store.stop().err();
        } else if let Some(profile_id) = self.store.link.current() {
            let start = Start {
                profile_id,
                ..self.store.link.desired.clone()
            };
            self.request_start(start);
        } else {
            self.show_window(ctx);
            self.import_profiles(None);
        }
    }
    fn set_plan(&mut self, ctx: &Context, mut plan: Start) {
        if !self.store.link.ready() {
            return;
        }
        if self.store.link.running() {
            self.show_window(ctx);
            self.show(Dialog::Confirm(Confirm::Restart(plan)));
        } else {
            self.store.link.selected =
                Some(plan.profile_id).filter(|id| self.store.profile(*id).is_some());
            plan.profile_id = self.store.link.selected.unwrap_or_default();
            self.store.link.desired = plan;
        }
    }
    fn current_plan(&self) -> Start {
        Start {
            profile_id: self.store.link.current().unwrap_or_default(),
            ..self.store.link.desired.clone()
        }
    }
    fn action(&mut self, ctx: &Context, action: Action) {
        if self.store.link.phase == Phase::Closing {
            return;
        }
        if action == Action::Quit {
            self.close(ctx);
            return;
        }
        if self.dialog.is_some() || self.quit_requested {
            self.show_window(ctx);
            return;
        }
        match action {
            Action::Toggle => self.toggle(ctx),
            Action::Proxy | Action::Tun | Action::Dns => {
                let mut start = self.current_plan();
                match action {
                    Action::Proxy => start.system_proxy = !start.system_proxy,
                    Action::Tun => start.tun = !start.tun,
                    _ => start.system_dns = !start.system_dns,
                }
                if action == Action::Dns
                    && start.system_dns
                    && validation::system_dns(&self.store.settings.dns).is_err()
                {
                    self.show_window(ctx);
                    self.go(Page::Settings);
                    self.settings.tab = settings::Section::Dns;
                    self.report(Issue::SystemDns);
                    return;
                }
                self.set_plan(ctx, start);
            }
            _ => {
                self.show_window(ctx);
                match action {
                    Action::Server => self.show(Dialog::Server(Box::default())),
                    Action::Route => self.show(Dialog::Route(Picker::default())),
                    Action::Exception => self.exception(None, None),
                    Action::Settings => self.go(Page::Settings),
                    _ => {}
                }
            }
        }
    }

    pub(super) fn themes_dir(&self) -> Option<PathBuf> {
        self.prefs_path
            .as_deref()
            .and_then(|p| p.parent())
            .map(|d| d.join("themes"))
    }

    pub(super) fn apply_theme_now(&mut self, ctx: &Context) {
        self.custom_rev = self.custom_rev.wrapping_add(1);
        let (light, dark, forced_dark) =
            themes::resolve_theme_pair(&self.prefs, &self.custom_themes);
        let runtime = ThemeRuntime::from_parts(
            light,
            dark,
            forced_dark,
            self.prefs.density,
            self.prefs.corner_style,
            self.prefs.font_scale,
        );
        tokens::install_runtime(ctx, self.prefs.theme, runtime, self.prefs.reduce_motion);
        self.applied = StyleKey::from_prefs(&self.prefs, self.custom_rev);
        self.set_title(ctx);
    }

    fn hot_reload_themes(&mut self, ctx: &Context) {
        if self.prefs_path.is_none() || self.preview.is_some() {
            return;
        }
        if ctx.input(|i| i.viewport().minimized == Some(true)) {
            return;
        }
        let themes_dir = self.themes_dir();
        let update =
            self.theme_watcher
                .poll(ctx, self.prefs_path.as_deref(), themes_dir.as_deref());
        let mut changed = false;
        if update.themes_changed {
            self.custom_themes = themes::load_custom_themes(themes_dir.as_deref());
            changed = true;
        }
        if update.prefs_changed
            && let Ok(disk) = Preferences::load(self.prefs_path.as_deref())
        {
            self.prefs.theme = disk.theme;
            self.prefs.theme_preset = disk.theme_preset;
            self.prefs.accent_override = disk.accent_override;
            self.prefs.density = disk.density;
            self.prefs.font_scale = disk.font_scale;
            self.prefs.corner_style = disk.corner_style;
            self.prefs.compact_sidebar = disk.compact_sidebar;
            self.prefs.show_speed_graph = disk.show_speed_graph;
            self.prefs.lang = disk.lang;
            self.prefs.reduce_motion = disk.reduce_motion;
            self.settings.theme_editor.accent_input =
                self.prefs.accent_override.clone().unwrap_or_default();
            changed = true;
        }
        if changed {
            themes::sync_appearance_base(&mut self.prefs, &self.custom_themes);
            self.apply_theme_now(ctx);
        }
    }

    fn sync_shell(&mut self, ctx: &Context) {
        let style = StyleKey::from_prefs(&self.prefs, self.custom_rev);
        if style != self.applied {
            self.apply_theme_now(ctx);
        }
        let link = &self.store.link;
        let cap = &self.store.capabilities;
        self.shell.sync(MenuState {
            lang: self.prefs.lang,
            demo: self.backend.demo(),
            phase: link.phase,
            recovery_pending: link.runtime.recovery_pending,
            has_profile: link.current().is_some(),
            proxy: link.desired.system_proxy,
            tun: link.desired.tun,
            dns: link.desired.system_dns,
            can_proxy: cap.system_proxy && self.store.settings.mixed_enabled,
            can_tun: cap.privileged,
            can_dns: cap.system_dns,
        });
    }

    fn pump(&mut self, ctx: &Context) {
        if let Some(client) = self.client.as_mut()
            && self.store.pump(client)
        {
            ctx.request_repaint();
        }
        while let Some(effect) = self.store.effects.pop_front() {
            match effect {
                Effect::End => {
                    self.exiting = true;
                    ctx.send_viewport_cmd(Window::Close);
                }
                Effect::Failed(id, purpose, issue) => {
                    if self.activity.traffic.request == Some(id) {
                        self.activity.traffic.request = None;
                    }
                    if self.routing.request.is_some_and(|(token, _)| token == id) {
                        self.routing.failed = true;
                        self.routing.request = None;
                    }
                    if purpose == Purpose::Capture {
                        self.capturing = None;
                    }
                    if matches!(purpose, Purpose::Coverage(_)) {
                        self.coverage_failed(id, issue);
                    }
                    if self.waiting == Some(id) {
                        self.waiting = None;
                        self.dialog_issue = Some(issue);
                        self.store.issue = None;
                    }
                }
                Effect::Reply(id, purpose, reply) => self.reply(ctx, id, purpose, reply),
                Effect::Event(event) => self.event(event),
                Effect::Changed => self.invalidate_route(),
            }
        }
        if self.store.link.phase == Phase::Offline {
            self.client = None;
            self.activity.traffic.request = None;
            self.waiting = None;
            self.pause_question = None;
            if self.hidden.get() {
                self.show_window(ctx);
            }
        }
        if let Some(remaining) = self.store.deadline() {
            ctx.request_repaint_after(remaining);
        }
    }
    fn reply(&mut self, ctx: &Context, id: u64, purpose: Purpose, reply: Reply) {
        let l = self.prefs.lang;
        if let Purpose::LoadRoute(route_id) = purpose
            && let Reply::Route(route) = reply
        {
            self.route_ready(id, route_id, route);
            return;
        }
        if purpose == Purpose::Migration
            && let Reply::Migration(status) = reply
        {
            self.settings.migration = status;
            return;
        }
        if purpose == Purpose::History {
            if let Err(issue) = self.activity.traffic.accept(id, reply) {
                self.report(issue);
            }
            return;
        }
        if purpose == Purpose::AssetChoices
            && let Reply::RuleSets(sets) = reply
        {
            self.settings.assets = Some(sets);
            return;
        }
        if let Purpose::Coverage(route_id) = purpose
            && let Reply::Route(route) = reply
        {
            self.coverage_ready(id, route_id, &route);
            return;
        }
        if self.waiting != Some(id) {
            return;
        }
        self.waiting = None;
        match (purpose, reply) {
            (Purpose::Selection, reply) => self.selector_result(reply),
            (Purpose::Archive, reply) => self.archive_result(ctx, reply),
            (Purpose::RuleSets, reply) => self.assets_result(reply),
            (Purpose::BindRoute(id), Reply::Route(route)) => self.save_binding(id, route),
            (Purpose::Backups, Reply::Backups(list)) => self.show(Dialog::Backups(list)),
            (Purpose::Backup, Reply::Backup(copy)) => {
                if let Some(Dialog::Backups(list)) = &mut self.dialog {
                    list.insert(0, copy);
                }
                self.flash(l.t("Копия создана", "Backup created"));
            }
            (Purpose::Restore, Reply::Backup(undo)) => self.after_restore(undo),
            (Purpose::OtpList, Reply::OtpList(entries)) => self.show(Dialog::OtpList(entries)),
            (Purpose::OtpCode(_), Reply::Code(code)) => {
                self.show(Dialog::OtpCode(credentials::Code::new(code)))
            }
            (Purpose::OtpMutation, Reply::Ok | Reply::Id(_) | Reply::Ids(_)) => self.otp_list(),
            (Purpose::Keys, Reply::Keys(keys)) => self.show(Dialog::Keys(keys, false)),
            (Purpose::SaveSettings, Reply::Ok) => {
                self.settings.draft = None;
                self.dismiss();
                self.flash(l.t("Настройки сохранены", "Settings saved"));
            }
            (Purpose::PreviewRoute, Reply::Route(route)) => self.route_preview(route),
            (Purpose::PreviewSource(remote), Reply::Sources(sources)) => {
                self.source_preview(sources, remote)
            }
            (Purpose::Explain, Reply::Decision(result)) => {
                if let Some(Dialog::Inspect(form)) = &mut self.dialog {
                    form.result = Some(result);
                }
            }
            (Purpose::SaveRoute, Reply::Id(id)) => {
                self.routing.selected = Some(id);
                self.invalidate_route();
                self.dismiss();
                self.flash(l.t("Маршрут сохранён", "Route saved"));
            }
            (Purpose::AddSource, Reply::Id(route_id)) => self.remote_saved(route_id),
            (Purpose::EditProfile(id, duplicate), Reply::Profile(mut profile)) => {
                let group = self.store.profile(id).map(|p| p.group).unwrap_or_default();
                if duplicate {
                    profile.name.push_str(l.t(" (копия)", " (copy)"));
                }
                self.show(Dialog::Profile(Box::new(
                    crate::forms::ProfileForm::from_profile(
                        (!duplicate).then_some(id),
                        group,
                        profile,
                    ),
                )));
            }
            (Purpose::EditGroup(id), Reply::Group(group)) => {
                self.show(Dialog::Group(Box::new(crate::forms::GroupForm {
                    id: Some(id),
                    group,
                    ..Default::default()
                })));
            }
            (Purpose::ArchiveGroup(id), Reply::Group(mut group)) => {
                group.archived = !group.archived;
                self.submit(
                    Op::SaveGroup {
                        id: Some(id),
                        group,
                    },
                    Purpose::SaveGroup,
                );
            }
            (Purpose::Preview, Reply::Preview(rows)) => {
                if let Some(Dialog::Import(form)) = &mut self.dialog {
                    form.preview = Some(rows);
                }
            }
            (Purpose::ExportProfile | Purpose::ExportRoute(_), Reply::Export(text)) => {
                self.export_ready(ctx, text)
            }
            (Purpose::SaveSubscription, Reply::Id(group_id)) => {
                self.store.queue(Op::Refresh { group_id }, Purpose::Refresh);
                self.dismiss();
                self.flash(l.t("Подписка сохранена", "Subscription saved"));
            }
            (Purpose::Prune, Reply::Changes(changes)) => {
                self.dismiss();
                self.flash(format!(
                    "{}  {}",
                    l.t("Удалено", "Removed"),
                    changes.removed.len()
                ));
            }
            (Purpose::SaveProfile, Reply::Changes(changes)) => {
                self.dismiss();
                self.flash(format!(
                    "{}  {}",
                    l.t("Добавлено", "Added"),
                    changes.added.len()
                ));
            }
            (Purpose::SaveGroup | Purpose::SaveProfile, Reply::Id(_))
            | (Purpose::Mutate, Reply::Ok) => {
                self.dismiss();
                self.flash(l.t("Сохранено", "Saved"));
            }
            _ => self.dialog_issue = Some(Issue::Protocol),
        }
    }
    fn event(&mut self, event: Event) {
        let l = self.prefs.lang;
        match event {
            Event::Capture(capture) => self.accept_capture(capture),
            Event::Log {
                at,
                level,
                message,
                code,
            } => {
                let level = match level {
                    WireLevel::Info => Level::Info,
                    WireLevel::Warn => Level::Warn,
                    WireLevel::Error => Level::Error,
                };
                let msg = l.log(message);
                let message = code
                    .map(|e| format!("{msg}. {}", l.error(e.into())))
                    .unwrap_or_else(|| msg.into());
                self.log.push(Entry {
                    time: at,
                    level,
                    message,
                });
            }
            Event::Finished {
                job_id,
                error,
                changes,
                ..
            } => {
                self.asset_finished(job_id, error);
                if error.is_none() {
                    if let Some(changes) = changes
                        && !changes.removed.is_empty()
                    {
                        self.flash(format!(
                            "{} {}",
                            l.t("Удалено профилей", "Profiles removed"),
                            changes.removed.len()
                        ));
                    } else {
                        self.flash(l.t("Готово", "Done"));
                    }
                }
            }
            _ => {}
        }
    }
    fn observe(&mut self, ctx: &Context) {
        if self.hidden.get()
            || ctx.input(|i| i.viewport().minimized == Some(true))
            || self.store.link.phase != Phase::Online
        {
            return;
        }
        let traffic = self.page == Page::Home;
        let connections = self.page == Page::Activity && self.activity.live_connections();
        if !traffic && !connections {
            return;
        }
        let now = Instant::now();
        if self.next_tick <= now {
            self.store.observe(traffic, connections);
            self.next_tick = now + Duration::from_secs(1);
        }
        ctx.request_repaint_after(self.next_tick.saturating_duration_since(now));
    }
    fn persist(&mut self) {
        if let Some(path) = &self.prefs_path {
            if self.store.catalog_version > 0 {
                self.prefs.selected = self
                    .store
                    .link
                    .current()
                    .filter(|_| self.prefs.remember_selection);
                self.prefs.route = self
                    .store
                    .link
                    .desired
                    .route_id
                    .filter(|_| self.prefs.remember_selection);
                self.prefs.favorites.clone_from(&self.store.favorites);
            }
            if let Err(e) = self.prefs.save(path) {
                self.store.issue = Some(e);
            } else {
                self.theme_watcher.record_prefs_saved(path);
            }
        }
    }
}

impl App {
    fn frame(&mut self, ctx: &Context) {
        if self.exiting {
            return;
        }
        if ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(Window::CancelClose);
            // Hide to tray only on an interactive close of a visible window.
            // A close sent while already hidden (e.g. installer/Restart Manager)
            // initiates a real shutdown so the core can restore network state.
            if self.prefs.close_to_tray
                && !self.hidden.get()
                && !self.quit_requested
                && self.shell.available()
                && self.store.link.phase != Phase::Closing
            {
                self.hidden.set(true);
                ctx.send_viewport_cmd(Window::Visible(false));
            } else {
                self.close(ctx);
            }
        }
        while let Some(action) = self.shell.poll() {
            self.action(ctx, action);
        }
        self.pump(ctx);
        if self.exiting {
            return;
        }
        self.file_events(ctx);
        if self.hidden.get() {
            self.mask_secrets();
        }
        self.sync_shell(ctx);
        self.observe(ctx);
        self.clipboard.tick(ctx);
        if !self.hidden.get() {
            self.hot_reload_themes(ctx);
            if !self.quit_requested {
                self.shortcuts(ctx);
            }
            self.window(ctx);
            self.modal(ctx);
            self.toast(ctx);
        }
        if let Some(mut preview) = self.preview.take() {
            preview.step(self, ctx);
            self.preview = Some(preview);
        }
        if self.store.has_outgoing() {
            ctx.request_repaint();
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.frame(ctx);
    }
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.persist();
    }
}
