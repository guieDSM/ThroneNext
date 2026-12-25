//! Reproducible native review captures. The CLI rejects this mode with a
//! process backend and ignores all saved user settings.
use super::*;
use crate::model::Rate;

const SCENES: &[&str] = &[
    "connection",
    "traffic",
    "servers",
    "profiles",
    "groups",
    "edit-profile",
    "invalid-profile",
    "chain",
    "selector",
    "import",
    "import-preview",
    "edit-group",
    "exception",
    "restart",
    "logs",
    "connections",
    "history",
    "by-profile",
    "routes",
    "route-inspect",
    "route-form",
    "rule",
    "route-import",
    "general",
    "appearance",
    "midnight-oled",
    "obsidian-mono",
    "nord-frost",
    "warm-paper",
    "mcp",
    "network",
    "dns",
    "tun",
    "security",
    "core",
    "shortcuts",
    "otp",
    "backups",
    "archive",
    "assets",
    "compact-dark",
    "compact-profiles",
    "compact-routes",
    "compact-exception",
    "compact-settings",
    "compact-network",
    "compact-logs",
    "compact-connection",
    "empty",
    "recovery",
    "offline",
];

pub(super) struct Preview {
    path: PathBuf,
    scene: usize,
    frames: u32,
    requested: bool,
}

impl Preview {
    pub(super) fn new(path: PathBuf) -> Self {
        Self {
            path,
            scene: 0,
            frames: 0,
            requested: false,
        }
    }
    pub(super) fn step(&mut self, app: &mut App, ctx: &Context) {
        if self.scene >= SCENES.len() {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(25));
        let scene = SCENES[self.scene];
        if self.requested {
            if let Some(image) = ctx.input(|i| {
                i.events.iter().find_map(|e| match e {
                    egui::Event::Screenshot { image, .. } => Some(image.clone()),
                    _ => None,
                })
            }) {
                if let Err(err) = std::fs::create_dir_all(&self.path) {
                    app.store.issue = Some(Issue::File);
                    eprintln!("create preview directory failed: {err}");
                    app.store.shutdown();
                    return;
                }
                let pixels: Vec<_> = image.pixels.iter().flat_map(|c| c.to_array()).collect();
                if let Err(err) = image::save_buffer(
                    self.path.join(format!("{scene}.png")),
                    &pixels,
                    image.width() as u32,
                    image.height() as u32,
                    image::ColorType::Rgba8,
                ) {
                    app.store.issue = Some(Issue::File);
                    eprintln!("save preview failed: {err}");
                    app.store.shutdown();
                    return;
                }
                self.requested = false;
                self.frames = 0;
                self.scene += 1;
                if self.scene == SCENES.len() {
                    app.store.shutdown();
                }
            }
            return;
        }
        if !(app.store.link.ready() || scene == "offline" && self.frames > 0)
            || app.store.loading()
            || app.store.catalog_version == 0
        {
            return;
        }
        if self.frames == 0 {
            app.dismiss();
            app.notice = None;
            app.store.issue = None;
            app.go(Page::Home);
            app.prefs.theme = Appearance::Light;
            app.prefs.theme_preset = "apple-light".into();
            app.prefs.lang = Lang::Ru;
            app.apply_theme_now(ctx);
            match scene {
                "traffic" => {
                    app.store.link.desired.system_proxy = true;
                    app.toggle(ctx);
                }
                "servers" => app.show(Dialog::Server(Box::default())),
                "restart" => {
                    app.go(Page::Settings);
                    app.settings.tab = settings::Section::Network;
                    app.show(Dialog::Progress);
                    app.submit(
                        Op::SetSettings {
                            settings: Box::new(app.store.settings.clone()),
                        },
                        Purpose::SaveSettings,
                    );
                }
                "assets" => {
                    app.go(Page::Settings);
                    app.settings.tab = settings::Section::Core;
                    app.show_assets();
                }
                "archive" => {
                    app.go(Page::Settings);
                    app.settings.tab = settings::Section::Core;
                    app.show_archive(0);
                }
                "backups" => {
                    app.go(Page::Settings);
                    app.settings.tab = settings::Section::Core;
                    app.fetch(Op::Backups {}, Purpose::Backups);
                }
                "profiles" => app.go(Page::Profiles),
                "chain" | "selector" => {
                    use crate::forms::{Composite, ProfileForm};
                    app.go(Page::Profiles);
                    let mut form = ProfileForm::new(
                        1,
                        if scene == "chain" {
                            dto::Protocol::Chain
                        } else {
                            dto::Protocol::Autoselector
                        },
                    );
                    if scene == "chain" {
                        form.name = "London → Helsinki".into();
                        form.composite = Some(Composite::Chain(vec![7, 1]));
                    } else {
                        form.name = "Северная Европа".into();
                        if let Some(Composite::Selector(s)) = &mut form.composite {
                            s.gid = 2;
                            s.country_filter = "FI, SE, DK".into();
                        }
                    }
                    app.show(Dialog::Profile(Box::new(form)));
                }
                "general" | "appearance" | "mcp" | "network" | "dns" | "tun" | "security"
                | "core" | "shortcuts" | "otp" => {
                    use settings::Section::*;
                    app.go(Page::Settings);
                    app.settings.tab = match scene {
                        "appearance" => Appearance,
                        "mcp" => Mcp,
                        "network" => Network,
                        "dns" => Dns,
                        "tun" => Tun,
                        "security" | "otp" => Security,
                        "core" => Core,
                        _ => General,
                    };
                    if scene == "shortcuts" {
                        app.show(Dialog::Shortcuts);
                    }
                    if scene == "otp" {
                        app.otp_list();
                    }
                }
                "midnight-oled" | "obsidian-mono" | "nord-frost" | "warm-paper" => {
                    app.prefs.theme_preset = scene.into();
                    themes::sync_appearance_base(&mut app.prefs, &app.custom_themes);
                    app.apply_theme_now(ctx);
                    app.store.link.desired.system_proxy = true;
                    app.toggle(ctx);
                }
                "routes" => app.go(Page::Routes),
                "route-form" => {
                    app.go(Page::Routes);
                    app.show(Dialog::RouteForm(Box::default()));
                }
                "rule" => {
                    app.go(Page::Routes);
                    app.show(Dialog::Rule(Box::new(rule_editor::RuleForm::new(
                        1, None, None, false,
                    ))));
                }
                "route-inspect" => {
                    app.go(Page::Routes);
                    let mut form = rule_editor::Inspector::new(1);
                    form.text = "cdn.example.org".into();
                    app.show(Dialog::Inspect(Box::new(form)));
                    app.submit(
                        Op::Explain {
                            route_id: 1,
                            probe: Box::new(dto::Probe {
                                domain: Some("cdn.example.org".into()),
                                ..Default::default()
                            }),
                        },
                        Purpose::Explain,
                    );
                }
                "route-import" => {
                    app.go(Page::Routes);
                    app.import_route(None);
                }
                "groups" => app.go(Page::Groups),
                "edit-profile" | "invalid-profile" => {
                    app.go(Page::Profiles);
                    app.new_profile();
                    if scene == "invalid-profile"
                        && let Some(Dialog::Profile(form)) = &mut app.dialog
                    {
                        form.name = "Paris".into();
                        form.server = "fr.example.org".into();
                        form.port = "70000".into();
                        app.dialog_issue = form.build().err();
                    }
                }
                "import-preview" => {
                    app.go(Page::Profiles);
                    let data = dto::Secret(
                        "socks5://fr.example.org:1080#Paris\nsocks5://es.example.org:1080#Madrid"
                            .into(),
                    );
                    app.import_profiles(Some(data.clone()));
                    app.submit(Op::PreviewImport { data }, Purpose::Preview);
                }
                "import" => {
                    app.go(Page::Profiles);
                    app.import_profiles(None);
                }
                "edit-group" => {
                    app.go(Page::Groups);
                    app.new_group(Some(dto::Secret::default()));
                }
                "exception" => app.exception(None, Some("music.example.net".into())),
                "logs" => app.go(Page::Activity),
                "connections" => {
                    app.go(Page::Activity);
                    app.activity.tab = activity::Tab::Connections;
                }
                "history" => {
                    app.go(Page::Activity);
                    app.preview_history();
                }
                "by-profile" => {
                    app.go(Page::Activity);
                    app.activity.tab = activity::Tab::History;
                    app.start_traffic(None);
                }
                "compact-dark" => {
                    app.prefs.lang = Lang::En;
                    app.prefs.theme = Appearance::Dark;
                    app.prefs.theme_preset = "apple-dark".into();
                    app.apply_theme_now(ctx);
                    ctx.send_viewport_cmd(Window::InnerSize(vec2(786., 662.)));
                }
                "compact-profiles" | "compact-routes" | "compact-exception"
                | "compact-settings" | "compact-connection" | "compact-network"
                | "compact-logs" => {
                    ctx.send_viewport_cmd(Window::InnerSize(layout::MIN.into()));
                    app.prefs.theme = Appearance::Dark;
                    app.prefs.theme_preset = "apple-dark".into();
                    app.apply_theme_now(ctx);
                    match scene {
                        "compact-profiles" => {
                            app.go(Page::Profiles);
                            if let Some(id) = app.store.link.current() {
                                app.catalog.selection.insert(id);
                            }
                        }
                        "compact-routes" => app.go(Page::Routes),
                        "compact-network" => {
                            app.go(Page::Settings);
                            app.settings.tab = settings::Section::Network;
                        }
                        "compact-logs" => {
                            app.go(Page::Activity);
                            app.activity.tab = activity::Tab::Logs;
                        }
                        "compact-exception" => {
                            app.exception(None, Some("music.example.net".into()))
                        }
                        "compact-settings" => {
                            app.go(Page::Settings);
                            app.settings.tab = settings::Section::Dns;
                        }
                        _ => {}
                    }
                }
                "empty" => {
                    ctx.send_viewport_cmd(Window::InnerSize(layout::INITIAL.into()));
                    app.store.link.apply(dto::Runtime::default());
                    app.store.link.selected = None;
                    app.store.link.desired = Start::default();
                    app.store.profiles = Default::default();
                    app.store.rates.clear();
                    app.store.stats = Default::default();
                }
                "recovery" => {
                    app.store.link.runtime.recovery_pending = true;
                }
                "offline" => app.store.offline(Issue::Offline),
                _ => {}
            }
        }
        if app.store.link.running() && scene != "connections" {
            sample_minute(app);
        }
        self.frames += 1;
        if self.frames >= 6
            && app.waiting.is_none()
            && app.routing.request.is_none()
            && app.activity.traffic.request.is_none()
        {
            self.requested = true;
            ctx.send_viewport_cmd(Window::Screenshot(egui::UserData::default()));
        }
    }
}

fn sample_minute(app: &mut App) {
    let now = dto::now();
    app.store.rates.clear();
    for i in 0..60 {
        let t = i as f32;
        let down = 1.5
            + 0.54 * (t / 4.).sin()
            + 0.22 * t.cos()
            + 0.4 * (t / 1.7).sin()
            + 0.1 * (t * 3.).cos();
        let up = 0.35 + 0.11 * (t / 2.5).sin() + 0.06 * t.cos() + 0.1 * (t / 1.8).sin();
        app.store.rates.push_back(Rate {
            at: now - 59 + i,
            down: (down * 1_048_576.) as u64,
            up: (up * 1_048_576.) as u64,
        });
    }
    app.store.stats.totals = dto::Bytes {
        down: 155_136_901,
        up: 41_811_092,
    };
    app.store.link.runtime.started_at = Some(now - 827);
    app.next_tick = Instant::now() + Duration::from_secs(120);
}
