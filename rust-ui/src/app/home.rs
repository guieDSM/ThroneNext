use super::*;
use crate::model::Rate;

impl App {
    pub(super) fn home(&mut self, ui: &mut Ui) {
        let height = ui.available_height();
        let l = self.prefs.lang;
        let p = Palette::get(ui);
        let link = &self.store.link;
        let running = link.running();
        let phase = link.phase;
        let ready = link.ready() && !link.runtime.recovery_pending;
        let has_profile = link.current().is_some();
        let current = self.store.current();
        let server = current
            .map(|p| {
                let protocol = p.protocol.to_uppercase();
                match p.latency {
                    Some(ms) => format!(
                        "{}   ·   {}   ·   {}",
                        p.name,
                        protocol,
                        l.latency(Some(ms), false)
                    ),
                    _ => format!("{}   ·   {}", p.name, protocol),
                }
            })
            .unwrap_or_else(|| l.t("Выбрать профиль", "Choose profile").into());
        let route = link
            .desired
            .route_id
            .and_then(|id| self.store.route(id))
            .map(|r| r.name.clone())
            .unwrap_or_else(|| l.t("По умолчанию", "Default").into());
        let subtitle = match phase {
            Phase::Online => {
                let elapsed = link
                    .runtime
                    .started_at
                    .map(|t| i18n::duration(dto::now().saturating_sub(t)))
                    .unwrap_or_default();
                let port = link
                    .runtime
                    .mixed_port
                    .map(|p| format!("   ·   127.0.0.1:{p}"))
                    .unwrap_or_default();
                format!("{elapsed}{port}")
            }
            Phase::Idle if !has_profile => l
                .t(
                    "Добавьте профиль для первого подключения",
                    "Add a profile to connect",
                )
                .into(),
            Phase::Idle => {
                let port = self.store.settings.mixed_port;
                if port == 0 {
                    l.t(
                        "Локальный порт выбирается при запуске",
                        "Local port assigned on start",
                    )
                    .into()
                } else {
                    format!(
                        "{}   127.0.0.1:{port}",
                        l.t("Локальный прокси", "Local proxy")
                    )
                }
            }
            Phase::Offline => l
                .t("Состояние сети неизвестно", "Network status unknown")
                .into(),
            _ => String::new(),
        };
        ScrollArea::vertical()
            .id_salt("home")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                c::line(ui, 64., |ui| {
                    let (rect, _) = ui.allocate_exact_size(vec2(46., 52.), Sense::hover());
                    let (fg, bg, symbol) = match phase {
                        Phase::Online => (p.positive, p.positive_bg, icon::CHECK_CIRCLE),
                        Phase::Offline => (p.error, p.panel, icon::WARNING_CIRCLE),
                        Phase::Idle => (p.subtle, p.panel, icon::POWER),
                        _ => (p.tint, p.selected, icon::ARROWS_CLOCKWISE),
                    };
                    ui.painter().circle_filled(rect.center(), 23., bg);
                    ui.painter().text(
                        rect.center(),
                        Align2::CENTER_CENTER,
                        symbol,
                        icon_font(26.),
                        fg,
                    );
                    ui.add_space(6.);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.;
                        c::title(ui, l.phase(phase));
                        if !subtitle.is_empty() {
                            c::secondary(ui, &subtitle);
                        }
                    });
                    c::trailing(ui, |ui| {
                        if phase != Phase::Offline {
                            ui.add_enabled_ui(ready, |ui| {
                                let r = if running {
                                    c::plain(ui, l.disconnect(), icon::POWER)
                                } else if !has_profile && phase == Phase::Idle {
                                    c::primary(
                                        ui,
                                        l.t("Добавить профиль", "Add profile"),
                                        icon::PLUS,
                                    )
                                } else {
                                    c::primary(ui, l.connect(), icon::POWER)
                                };
                                if r.clicked() {
                                    self.toggle(ui.ctx());
                                }
                            });
                        }
                    });
                });
                ui.add_space(12.);
                ui.add_enabled_ui(ready, |ui| {
                    c::surface(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 2.;
                        if c::action_row(ui, icon::GLOBE, l.server(), &server).clicked() {
                            if has_profile {
                                self.show(Dialog::Server(Box::default()));
                            } else {
                                self.go(Page::Profiles);
                            }
                        }
                        c::rule(ui);
                        if c::action_row(ui, icon::GIT_BRANCH, l.route(), &route).clicked() {
                            self.show(Dialog::Route(Picker::default()));
                        }
                    });
                    ui.add_space(9.);
                    let modes = self.current_plan();
                    let caps = &self.store.capabilities;
                    let rows = [
                        (
                            Action::Proxy,
                            icon::DESKTOP,
                            modes.system_proxy,
                            caps.system_proxy,
                            l.t(
                                "Прокси для приложений, которые используют системные настройки",
                                "Proxy for apps that follow system settings",
                            ),
                        ),
                        (
                            Action::Tun,
                            icon::NETWORK,
                            modes.tun,
                            caps.privileged,
                            l.t(
                                "Маршрутизировать трафик через виртуальный сетевой интерфейс",
                                "Route traffic through a virtual network interface",
                            ),
                        ),
                        (
                            Action::Dns,
                            icon::TREE_STRUCTURE,
                            modes.system_dns,
                            caps.system_dns,
                            l.t(
                                "Использовать DNS ядра для системных запросов",
                                "Use core DNS for system requests",
                            ),
                        ),
                    ];
                    c::surface(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 1.;
                        for (i, (action, symbol, mut on, enabled, hint)) in
                            rows.into_iter().enumerate()
                        {
                            if i > 0 {
                                c::rule(ui);
                            }
                            c::line(ui, 40., |ui| {
                                ui.add_space(4.);
                                c::glyph(ui, symbol, 19., p.subtle);
                                ui.add_space(2.);
                                ui.label(RichText::new(action.label(l)).size(size::LABEL))
                                    .on_hover_text(hint);
                                c::trailing(ui, |ui| {
                                    ui.add_enabled_ui(enabled, |ui| {
                                        if c::toggle(ui, action.label(l), &mut on)
                                            .on_hover_text(hint)
                                            .changed()
                                        {
                                            self.action(ui.ctx(), action);
                                        }
                                    });
                                    if !enabled {
                                        c::caption(
                                            ui,
                                            if action == Action::Tun {
                                                l.t(
                                                    "Нужны права администратора",
                                                    "Requires administrator access",
                                                )
                                            } else {
                                                l.t("Недоступно", "Unavailable")
                                            },
                                        );
                                    }
                                });
                            });
                        }
                    });
                    c::line(ui, 34., |ui| {
                        if c::button(ui, l.exception(), icon::PLUS, c::Kind::Quiet).clicked() {
                            self.action(ui.ctx(), Action::Exception);
                        }
                    });
                });
                ui.add_space(8.);
                let chart_height = (height - 491.).clamp(96., 240.);
                self.traffic(ui, chart_height);
            });
    }

    fn traffic(&self, ui: &mut Ui, height: f32) {
        let l = self.prefs.lang;
        let p = Palette::get(ui);
        let show = self.store.settings.stats;
        let running = self.store.link.running();
        c::line(ui, 28., |ui| {
            c::section(ui, l.t("Трафик", "Traffic"));
            c::trailing(ui, |ui| {
                if show {
                    c::caption(ui, l.t("Последняя минута", "Last minute"));
                }
            });
        });
        if !show {
            c::secondary(
                ui,
                l.t(
                    "Сбор статистики выключен в настройках ядра.",
                    "Traffic statistics are off in core settings.",
                ),
            );
            return;
        }
        let latest = self.store.rates.back().copied().unwrap_or_default();
        let totals = self.store.stats.totals;
        ui.columns(2, |columns| {
            for (ui, (label, symbol, color, rate, total)) in columns.iter_mut().zip([
                (
                    l.t("Приём", "Download"),
                    icon::ARROW_DOWN,
                    p.down,
                    latest.down,
                    totals.down,
                ),
                (
                    l.t("Отдача", "Upload"),
                    icon::ARROW_UP,
                    p.up,
                    latest.up,
                    totals.up,
                ),
            ]) {
                c::line(ui, 38., |ui| {
                    c::glyph(ui, symbol, 17., color);
                    c::secondary(ui, label);
                    ui.label(
                        RichText::new(l.speed(rate))
                            .font(medium(size::SECTION))
                            .color(color),
                    );
                    if ui.available_width() > 85. {
                        c::caption(ui, format!("{} {}", l.t("всего", "total"), l.bytes(total)))
                            .on_hover_text(l.t("Всего за сеанс", "Session total"));
                    }
                });
            }
        });
        let points: Vec<_> = self.store.rates.iter().copied().collect();
        graph(ui, &points, l, height, running);
    }
}

/// A shared linear scale keeps the two directions comparable. Long breaks in
/// observation (e.g. time spent in the tray) are gaps, never interpolated.
fn graph(ui: &mut Ui, points: &[Rate], l: Lang, height: f32, running: bool) {
    let p = Palette::get(ui);
    let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let plot = Rect::from_min_max(rect.min + vec2(1., 10.), rect.max - vec2(1., 21.));
    let painter = ui.painter();
    let last = points.last().map(|s| s.at).unwrap_or_default();
    let visible = points.iter().filter(|s| s.at > last - 60);
    let peak = visible
        .clone()
        .map(|s| s.down.max(s.up))
        .max()
        .unwrap_or_default()
        .max(1);
    let scale = peak as f32 * 1.1;
    let x = |t: i64| plot.right() - (last - t) as f32 * plot.width() / 59.;
    let y = |n: u64| plot.bottom() - plot.height() * n as f32 / scale;
    let tick = body(size::CAPTION);
    for i in 0..=4 {
        let y = plot.bottom() - i as f32 * plot.height() / 4.;
        painter.hline(
            plot.x_range(),
            y,
            Stroke::new(
                1_f32,
                if i == 0 {
                    p.line
                } else {
                    p.line.gamma_multiply(0.65)
                },
            ),
        );
    }
    for (v, align, text) in [
        (plot.left(), Align2::LEFT_BOTTOM, l.t("60 с", "60s")),
        (plot.center().x, Align2::CENTER_BOTTOM, l.t("30 с", "30s")),
        (plot.right(), Align2::RIGHT_BOTTOM, l.t("Сейчас", "Now")),
    ] {
        painter.text(pos2(v, rect.bottom()), align, text, tick.clone(), p.subtle);
    }
    if points.is_empty() {
        let msg = if running {
            l.t("Ожидание данных…", "Waiting for traffic…")
        } else {
            l.t("Нет активного подключения", "No active connection")
        };
        let galley = painter.layout_no_wrap(msg.into(), body(size::BODY), p.subtle);
        let text = Rect::from_center_size(plot.center(), galley.size());
        painter.rect_filled(text.expand2(vec2(12., 1.)), 2, p.canvas);
        painter.galley(text.min, galley, p.subtle);
        return;
    }
    let mut previous: Option<Rate> = None;
    for s in visible.clone() {
        if let Some(a) = previous
            && s.at - a.at <= 2
        {
            for (before, now, color) in [(a.down, s.down, p.down), (a.up, s.up, p.up)] {
                painter.line_segment(
                    [pos2(x(a.at), y(before)), pos2(x(s.at), y(now))],
                    Stroke::new(2_f32, color),
                );
            }
        }
        previous = Some(*s);
    }
    let hover = r.hover_pos().and_then(|mouse| {
        visible
            .min_by_key(|s| (x(s.at) - mouse.x).abs() as i32)
            .filter(|s| (x(s.at) - mouse.x).abs() <= plot.width() / 59.)
    });
    if let Some(point) = hover.or(points.last()) {
        let x = x(point.at).clamp(plot.left() + 3., plot.right() - 3.);
        if hover.is_some() {
            painter.vline(x, plot.y_range(), Stroke::new(1_f32, p.subtle));
        }
        for (n, color) in [(point.down, p.down), (point.up, p.up)] {
            painter.circle(pos2(x, y(n)), 3.5, color, Stroke::new(1_f32, p.canvas));
        }
    }
    if let Some(s) = hover {
        r.on_hover_text(format!(
            "{} UTC\n{}   {}\n{}   {}",
            i18n::timestamp(s.at),
            l.t("Приём", "Download"),
            l.speed(s.down),
            l.t("Отдача", "Upload"),
            l.speed(s.up)
        ));
    }
}
