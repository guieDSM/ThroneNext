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
    "import",
    "edit-group",
    "exception",
    "logs",
    "connections",
    "history",
    "routes",
    "route-inspect",
    "route-form",
    "rule",
    "route-import",
    "general",
    "network",
    "dns",
    "tun",
    "security",
    "core",
    "shortcuts",
    "otp",
    "compact-dark",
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
                std::fs::create_dir_all(&self.path).expect("create preview directory");
                let pixels: Vec<_> = image.pixels.iter().flat_map(|c| c.to_array()).collect();
                image::save_buffer(
                    self.path.join(format!("{scene}.png")),
                    &pixels,
                    image.width() as u32,
                    image.height() as u32,
                    image::ColorType::Rgba8,
                )
                .expect("save preview");
                self.requested = false;
                self.frames = 0;
                self.scene += 1;
                if self.scene == SCENES.len() {
                    app.store.shutdown();
                }
            }
            return;
        }
        if !app.store.link.ready() || app.store.loading() || app.store.catalog_version == 0 {
            return;
        }
        if self.frames == 0 {
            app.dismiss();
            app.notice = None;
            app.go(Page::Home);
            app.prefs.theme = Appearance::Light;
            app.prefs.lang = Lang::Ru;
            match scene {
                "traffic" => {
                    app.store.link.desired.system_proxy = true;
                    app.toggle(ctx);
                }
                "servers" => app.show(Dialog::Server(Box::default())),
                "profiles" => app.go(Page::Profiles),
                "general" | "network" | "dns" | "tun" | "security" | "core" | "shortcuts"
                | "otp" => {
                    use settings::Section::*;
                    app.go(Page::Settings);
                    app.settings.tab = match scene {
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
                "edit-profile" => {
                    app.go(Page::Profiles);
                    app.new_profile();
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
                "compact-dark" => {
                    app.prefs.lang = Lang::En;
                    app.prefs.theme = Appearance::Dark;
                    ctx.send_viewport_cmd(Window::InnerSize(vec2(786., 662.)));
                }
                _ => {}
            }
        }
        if app.store.link.running() && scene != "connections" {
            sample_minute(app);
        }
        self.frames += 1;
        if self.frames >= 6 && app.waiting.is_none() && app.routing.request.is_none() {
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
