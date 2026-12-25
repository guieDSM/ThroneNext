//! Appearance gallery, customization controls, live custom theme editor
//! with WCAG 2.1 contrast indicators, and Agents / MCP configuration panel.
use super::*;
use crate::design::themes::{
    self, ACCENT_SWATCHES, BUILTIN_THEMES, BaseMode, CUSTOM_PREFIX, CornerStyle, CustomThemeFile,
    Density, SYSTEM_PRESET, ThemeColors, ThemeRuntime,
};
use std::path::Path;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(in crate::app) enum McpAccessMode {
    ReadOnly,
    #[default]
    Themes,
    Full,
}

impl McpAccessMode {
    pub const fn cli_value(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::Themes => "themes",
            Self::Full => "full",
        }
    }

    pub const fn label(self, l: Lang) -> &'static str {
        match self {
            Self::ReadOnly => l.t("Только чтение", "Read-only"),
            Self::Themes => l.t("Диагностика и темы", "Diagnostics & themes"),
            Self::Full => l.t("Полный доступ", "Full access"),
        }
    }

    pub const fn summary(self, l: Lang) -> &'static str {
        match self {
            Self::ReadOnly => l.t(
                "Только чтение диагностики, правил маршрутизации и статистики.",
                "Read-only access to diagnostics, routing explanations, and statistics.",
            ),
            Self::Themes => l.t(
                "Диагностика и управление темами/оформлением UI без изменения конфигурации ядра.",
                "Diagnostics plus UI theme and appearance edits without modifying core configuration.",
            ),
            Self::Full => l.t(
                "Полный доступ: диагностика, темы, настройки ядра, исключения и подключение.",
                "Full access: diagnostics, themes, core settings, exceptions, and connection control.",
            ),
        }
    }
}

#[derive(Default)]
pub(in crate::app) struct ThemeEditor {
    pub theme: Option<CustomThemeFile>,
    pub editing_existing: bool,
    pub accent_input: String,
    pub mcp_mode: McpAccessMode,
    pub color_inputs: std::collections::BTreeMap<&'static str, String>,
    pub error: Option<String>,
}

impl ThemeEditor {
    pub fn open_from(&mut self, theme: CustomThemeFile, existing: bool) {
        self.color_inputs.clear();
        let p = theme.palette();
        for (key, c) in key_colors(p) {
            self.color_inputs.insert(key, themes::format_hex_color(c));
        }
        self.theme = Some(theme);
        self.editing_existing = existing;
        self.error = None;
    }
}

fn key_colors(p: Palette) -> [(&'static str, Color32); 13] {
    [
        ("canvas", p.canvas),
        ("rail", p.rail),
        ("panel", p.panel),
        ("field", p.field),
        ("text", p.text),
        ("subtle", p.subtle),
        ("primary", p.primary),
        ("tint", p.tint),
        ("positive", p.positive),
        ("warning", p.warning),
        ("error", p.error),
        ("line", p.line),
        ("outline", p.outline),
    ]
}

fn set_color_field(colors: &mut ThemeColors, key: &str, hex: String) {
    let slot = match key {
        "canvas" => &mut colors.canvas,
        "rail" => &mut colors.rail,
        "panel" => &mut colors.panel,
        "field" => &mut colors.field,
        "text" => &mut colors.text,
        "subtle" => &mut colors.subtle,
        "primary" => &mut colors.primary,
        "tint" => &mut colors.tint,
        "positive" => &mut colors.positive,
        "warning" => &mut colors.warning,
        "error" => &mut colors.error,
        "line" => &mut colors.line,
        "outline" => &mut colors.outline,
        _ => return,
    };
    *slot = Some(hex);
}

fn color_label(l: Lang, key: &str) -> &'static str {
    match key {
        "canvas" => l.t("Фон окна", "Canvas"),
        "rail" => l.t("Боковая панель", "Sidebar"),
        "panel" => l.t("Карточки", "Panel"),
        "field" => l.t("Поля ввода", "Field"),
        "text" => l.t("Основной текст", "Primary text"),
        "subtle" => l.t("Вторичный текст", "Secondary text"),
        "primary" => l.t("Основная кнопка", "Primary button"),
        "tint" => l.t("Акцент и ссылки", "Accent & links"),
        "positive" => l.t("Успех / онлайн", "Positive"),
        "warning" => l.t("Предупреждение", "Warning"),
        "error" => l.t("Ошибка", "Error"),
        "line" => l.t("Разделители", "Divider"),
        "outline" => l.t("Контур", "Outline"),
        _ => "",
    }
}

fn theme_card(
    ui: &mut Ui,
    width: f32,
    name: &str,
    badge: Option<&str>,
    palette: Palette,
    active: bool,
) -> egui::Response {
    let rt = ThemeRuntime::get(ui.ctx());
    let cur = Palette::get(ui);
    let height = 96.;
    let (rect, r) = ui.allocate_exact_size(vec2(width, height), Sense::click());
    r.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, active, name)
    });
    let border = if active {
        Stroke::new(2.0_f32, cur.tint)
    } else if r.hovered() {
        Stroke::new(1.5_f32, cur.outline)
    } else {
        Stroke::new(1.0_f32, cur.line)
    };
    let bg = if active {
        cur.selected
    } else if r.hovered() {
        cur.hovered
    } else {
        cur.field
    };
    let painter = ui.painter();
    painter.rect_filled(rect, rt.group_radius, bg);
    painter.rect_stroke(rect, rt.group_radius, border, egui::StrokeKind::Inside);

    // Mini window preview swatch inside the card.
    let preview = Rect::from_min_max(
        rect.min + vec2(8., 8.),
        pos2(rect.right() - 8., rect.top() + 58.),
    );
    let inner_r = rt.radius.min(6);
    painter.rect_filled(preview, inner_r, palette.canvas);
    let rail = Rect::from_min_max(
        preview.min,
        pos2(preview.left() + preview.width() * 0.25, preview.bottom()),
    );
    painter.rect_filled(
        rail,
        egui::CornerRadius {
            nw: inner_r,
            sw: inner_r,
            ne: 0,
            se: 0,
        },
        palette.rail,
    );
    // Sidebar lines
    for i in 0..3 {
        let y = rail.top() + 10. + i as f32 * 9.;
        painter.rect_filled(
            Rect::from_min_size(pos2(rail.left() + 6., y), vec2(rail.width() - 12., 4.)),
            2,
            if i == 0 {
                palette.tint
            } else {
                palette.outline
            },
        );
    }
    // Panel card & primary pill & positive dot
    let panel = Rect::from_min_max(
        pos2(rail.right() + 7., preview.top() + 8.),
        pos2(preview.right() - 7., preview.bottom() - 8.),
    );
    painter.rect_filled(panel, 4, palette.panel);
    painter.rect_filled(
        Rect::from_min_size(
            pos2(panel.left() + 6., panel.top() + 6.),
            vec2(panel.width() * 0.55, 5.),
        ),
        2,
        palette.text,
    );
    painter.rect_filled(
        Rect::from_min_size(
            pos2(panel.left() + 6., panel.top() + 16.),
            vec2(panel.width() * 0.38, 4.),
        ),
        2,
        palette.subtle,
    );
    painter.circle_filled(
        pos2(panel.right() - 9., panel.top() + 9.),
        3.5,
        palette.positive,
    );
    let pill = Rect::from_min_size(
        pos2(panel.left() + 6., panel.bottom() - 12.),
        vec2(panel.width() * 0.44, 7.),
    );
    painter.rect_filled(pill, 3, palette.primary);
    painter.rect_stroke(
        preview,
        inner_r,
        Stroke::new(1_f32, palette.line),
        egui::StrokeKind::Inside,
    );

    if active {
        let badge_pos = pos2(preview.right() - 10., preview.bottom() - 10.);
        painter.circle_filled(badge_pos, 7., cur.primary);
        painter.text(
            badge_pos,
            Align2::CENTER_CENTER,
            icon::CHECK,
            icon_font(10.),
            cur.on_primary,
        );
    }

    // Label row + optional AAA badge.
    let label_rect = Rect::from_min_max(
        pos2(rect.left() + 10., preview.bottom() + 4.),
        pos2(
            rect.right() - if badge.is_some() { 42. } else { 10. },
            rect.bottom() - 6.,
        ),
    );
    c::clipped(
        ui,
        label_rect,
        name,
        medium(rt.caption_size),
        if active { cur.tint } else { cur.text },
        Align::LEFT,
    );
    if let Some(tag) = badge {
        let tag_rect = Rect::from_min_max(
            pos2(rect.right() - 40., preview.bottom() + 9.),
            pos2(rect.right() - 8., rect.bottom() - 9.),
        );
        painter.rect_filled(tag_rect, 4, cur.positive_bg);
        painter.text(
            tag_rect.center(),
            Align2::CENTER_CENTER,
            tag,
            medium(10.5),
            cur.positive,
        );
    }
    r.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn contrast_badge(ui: &mut Ui, label: &str, ratio: f64) {
    let p = Palette::get(ui);
    let (grade, fg, bg) = if ratio >= 7.0 {
        ("AAA", p.positive, p.positive_bg)
    } else if ratio >= 4.5 {
        ("AA", p.tint, p.selected)
    } else {
        ("LOW", p.error, p.panel)
    };
    egui::Frame::new()
        .fill(bg)
        .corner_radius(6)
        .inner_margin(egui::Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.label(
                RichText::new(format!("{label}: {ratio:.1}:1 ({grade})"))
                    .size(11.5)
                    .color(fg),
            );
        });
}

fn open_directory(path: &Path) -> bool {
    if !path.is_dir() {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if crate::files::is_reparse(&meta) {
        return false;
    }
    #[cfg(windows)]
    let status = std::process::Command::new("explorer.exe").arg(path).spawn();
    #[cfg(target_os = "macos")]
    let status = std::process::Command::new("open").arg(path).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let status = std::process::Command::new("xdg-open").arg(path).spawn();
    status.is_ok()
}

impl App {
    pub(super) fn appearance_settings(&mut self, ui: &mut Ui) {
        let l = self.prefs.lang;
        let cur_p = Palette::get(ui);
        let rt = ThemeRuntime::get(ui.ctx());
        let is_dark = ui.visuals().dark_mode;

        header(ui, l.t("Темы оформления", "Themes"));
        let avail = ui.available_width();
        let cols = if avail >= 660. { 3 } else { 2 };
        let gap = 10.;
        let card_w = ((avail - gap * (cols - 1) as f32) / cols as f32)
            .floor()
            .max(150.);

        // System card + 14 curated built-in themes.
        let mut selected_preset: Option<String> = None;
        let system_palette = if is_dark {
            Palette::DARK
        } else {
            Palette::LIGHT
        };
        ui.spacing_mut().item_spacing = vec2(gap, gap);
        let mut cards: Vec<(String, String, Option<&'static str>, Palette)> =
            Vec::with_capacity(1 + BUILTIN_THEMES.len() + self.custom_themes.len());
        cards.push((
            SYSTEM_PRESET.into(),
            l.t("Системная", "System").into(),
            Some(if is_dark { "DARK" } else { "LIGHT" }),
            system_palette,
        ));
        for t in &BUILTIN_THEMES {
            cards.push((
                t.id.into(),
                t.name(l).into(),
                t.high_contrast.then_some("AAA"),
                t.palette,
            ));
        }
        for ct in &self.custom_themes {
            cards.push((
                ct.preset_key(),
                ct.display_name(l).into(),
                Some("JSON"),
                ct.palette(),
            ));
        }
        for row in cards.chunks(cols) {
            ui.horizontal(|ui| {
                for (id, name, badge, pal) in row {
                    let active = self.prefs.theme_preset == *id;
                    if theme_card(ui, card_w, name, *badge, *pal, active).clicked() {
                        selected_preset = Some(id.clone());
                    }
                }
            });
        }
        if let Some(preset) = selected_preset {
            self.prefs.theme_preset = preset;
            themes::sync_appearance_base(&mut self.prefs, &self.custom_themes);
            self.apply_theme_now(ui.ctx());
            self.persist();
        }

        ui.spacing_mut().item_spacing = vec2(rt.item_gap[0], rt.item_gap[1]);
        header(ui, l.t("Кастомизация", "Customization"));
        c::surface(ui, |ui| {
            // Accent override swatches + hex input + reset.
            c::line(ui, 40., |ui| {
                ui.label(l.t("Акцентный цвет", "Accent color"));
                c::trailing(ui, |ui| {
                    if self.prefs.accent_override.is_some()
                        && c::quiet(ui, l.t("Сброс", "Reset")).clicked()
                    {
                        self.prefs.accent_override = None;
                        self.settings.theme_editor.accent_input.clear();
                        self.apply_theme_now(ui.ctx());
                        self.persist();
                    }
                    let apply_hex = c::plain(ui, "OK", "").clicked();
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.settings.theme_editor.accent_input)
                            .desired_width(86.)
                            .char_limit(7)
                            .hint_text("#1466ce"),
                    );
                    if (apply_hex
                        || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))))
                        && !self.settings.theme_editor.accent_input.trim().is_empty()
                    {
                        let raw = self.settings.theme_editor.accent_input.trim();
                        if themes::parse_hex_color(raw).is_some() {
                            self.prefs.accent_override = Some(raw.to_ascii_lowercase());
                            self.settings.theme_editor.error = None;
                            self.apply_theme_now(ui.ctx());
                            self.persist();
                        } else {
                            self.settings.theme_editor.error = Some(
                                l.t("Введите цвет в формате #RRGGBB.", "Use #RRGGBB format.")
                                    .into(),
                            );
                        }
                    }
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.;
                for (hex, ru, en) in ACCENT_SWATCHES {
                    let Some(color) = themes::parse_hex_color(hex) else {
                        continue;
                    };
                    let selected = self
                        .prefs
                        .accent_override
                        .as_deref()
                        .is_some_and(|v| v.eq_ignore_ascii_case(hex));
                    let (rect, r) = ui.allocate_exact_size(vec2(26., 26.), Sense::click());
                    ui.painter().circle_filled(rect.center(), 10., color);
                    if selected {
                        ui.painter().circle_stroke(
                            rect.center(),
                            12.5,
                            Stroke::new(2_f32, cur_p.text),
                        );
                    } else if r.hovered() {
                        ui.painter().circle_stroke(
                            rect.center(),
                            12.,
                            Stroke::new(1.5_f32, cur_p.outline),
                        );
                    }
                    if r.on_hover_text(l.t(ru, en)).clicked() {
                        self.prefs.accent_override = Some(hex.into());
                        self.settings.theme_editor.accent_input = hex.into();
                        self.settings.theme_editor.error = None;
                        self.apply_theme_now(ui.ctx());
                        self.persist();
                    }
                }
            });
            if let Some(err) = &self.settings.theme_editor.error {
                ui.colored_label(cur_p.error, err);
            }
            c::rule(ui);
            let mut density = self.prefs.density;
            options(
                ui,
                l.t("Плотность", "Density"),
                &mut density,
                &[
                    (Density::Compact, Density::Compact.label(l)),
                    (Density::Standard, Density::Standard.label(l)),
                    (Density::Comfortable, Density::Comfortable.label(l)),
                ],
            );
            if density != self.prefs.density {
                self.prefs.density = density;
                self.apply_theme_now(ui.ctx());
                self.persist();
            }
            c::rule(ui);
            let mut scale = self.prefs.font_scale;
            c::line(ui, 38., |ui| {
                ui.label(l.t("Масштаб шрифта", "Font scale"));
                c::trailing(ui, |ui| {
                    ui.add(egui::Slider::new(&mut scale, 85..=130).suffix("%"));
                    for preset in [120u16, 110, 100, 90] {
                        c::choice(ui, &mut scale, preset, &format!("{preset}%"));
                    }
                });
            });
            if scale != self.prefs.font_scale {
                self.prefs.font_scale = scale;
                self.apply_theme_now(ui.ctx());
            }
            c::rule(ui);
            let mut corners = self.prefs.corner_style;
            options(
                ui,
                l.t("Скругление углов", "Corner style"),
                &mut corners,
                &[
                    (CornerStyle::Sharp, CornerStyle::Sharp.label(l)),
                    (CornerStyle::Apple, CornerStyle::Apple.label(l)),
                    (CornerStyle::Soft, CornerStyle::Soft.label(l)),
                ],
            );
            if corners != self.prefs.corner_style {
                self.prefs.corner_style = corners;
                self.apply_theme_now(ui.ctx());
                self.persist();
            }
            c::rule(ui);
            if c::switch_line(
                ui,
                l.t("Узкая боковая панель", "Compact sidebar"),
                &mut self.prefs.compact_sidebar,
            ) {
                self.persist();
            }
            c::rule(ui);
            if c::switch_line(
                ui,
                l.t("График скорости на главной", "Show speed graph on Home"),
                &mut self.prefs.show_speed_graph,
            ) {
                self.persist();
            }
            c::rule(ui);
            if c::switch_line(
                ui,
                l.t("Уменьшить движение", "Reduce motion"),
                &mut self.prefs.reduce_motion,
            ) {
                self.persist();
            }
        });

        header(ui, l.t("Пользовательские темы", "Custom themes"));
        c::surface(ui, |ui| {
            let active_custom = self
                .prefs
                .theme_preset
                .strip_prefix(CUSTOM_PREFIX)
                .and_then(|id| self.custom_themes.iter().find(|t| t.id == id))
                .cloned();
            ui.horizontal_wrapped(|ui| {
                if c::primary(
                    ui,
                    l.t("Создать копию и настроить", "Duplicate & customize"),
                    icon::PAINT_BRUSH,
                )
                .clicked()
                {
                    let active_pal = Palette::get(ui);
                    let base = if is_dark {
                        BaseMode::Dark
                    } else {
                        BaseMode::Light
                    };
                    let new_id = themes::next_custom_id("my-theme", &self.custom_themes);
                    let draft = CustomThemeFile::from_palette(
                        new_id,
                        "My Theme".into(),
                        Some("Моя тема".into()),
                        base,
                        active_pal,
                        &self.prefs,
                    );
                    self.settings.theme_editor.open_from(draft, false);
                }
                if let Some(ct) = active_custom.clone() {
                    if c::plain(ui, l.edit(), icon::PENCIL_SIMPLE).clicked() {
                        self.settings.theme_editor.open_from(ct.clone(), true);
                    }
                    if c::plain(
                        ui,
                        l.t("Экспорт JSON", "Export JSON"),
                        icon::FILE_ARROW_DOWN,
                    )
                    .clicked()
                        && let Ok(json) = ct.to_json_pretty()
                    {
                        self.file(
                            ui.ctx(),
                            FileJob::Save {
                                data: dto::Secret(json),
                                filename: "custom-theme.json",
                            },
                        );
                    }
                    if c::button(ui, l.delete(), icon::TRASH, c::Kind::Destructive).clicked() {
                        if let Some(dir) = self.themes_dir() {
                            if let Err(issue) = themes::delete_custom_theme(&dir, &ct.id) {
                                self.report(issue);
                            } else {
                                self.theme_watcher.record_themes_saved(&dir);
                            }
                        }
                        self.custom_themes.retain(|t| t.id != ct.id);
                        self.prefs.theme_preset = ct.base.appearance().preset_id().into();
                        themes::sync_appearance_base(&mut self.prefs, &self.custom_themes);
                        self.settings.theme_editor.theme = None;
                        self.apply_theme_now(ui.ctx());
                        self.persist();
                    }
                }
                if c::plain(ui, l.t("Импорт JSON", "Import JSON"), icon::FILE_PLUS).clicked()
                {
                    self.file(ui.ctx(), FileJob::Read(None, Destination::Theme));
                }
                if let Some(dir) = self.themes_dir()
                    && c::plain(ui, l.t("Открыть папку", "Open folder"), icon::FOLDER_OPEN)
                        .clicked()
                {
                    let _ = std::fs::create_dir_all(&dir);
                    if !open_directory(&dir) {
                        self.report(Issue::File);
                    }
                }
            });
            if let Some(dir) = self.themes_dir() {
                c::caption(ui, dir.to_string_lossy().into_owned());
            } else {
                c::caption(
                    ui,
                    l.t(
                        "Сохранение отключено (--no-save); правки действуют в текущем окне.",
                        "Saving is disabled (--no-save); edits apply to this session only.",
                    ),
                );
            }
        });

        self.render_theme_editor(ui);
    }

    fn render_theme_editor(&mut self, ui: &mut Ui) {
        let l = self.prefs.lang;
        let Some(mut draft) = self.settings.theme_editor.theme.take() else {
            return;
        };
        let mut keep_open = true;
        let mut live_changed = false;
        let mut save_clicked = false;

        ui.add_space(8.);
        c::section(ui, l.t("Редактор темы", "Theme editor"));
        c::surface(ui, |ui| {
            ui.columns(2, |cols| {
                if !self.settings.theme_editor.editing_existing {
                    c::input(
                        &mut cols[0],
                        "ID (a-z, 0-9, -, _)",
                        &mut draft.id,
                        "my-theme",
                    );
                } else {
                    c::field_label(&mut cols[0], "ID");
                    c::secondary(&mut cols[0], &draft.id);
                }
                let mut base = draft.base;
                options(
                    &mut cols[1],
                    l.t("База", "Base"),
                    &mut base,
                    &[
                        (BaseMode::Light, l.t("Светлая", "Light")),
                        (BaseMode::Dark, l.t("Тёмная", "Dark")),
                    ],
                );
                if base != draft.base {
                    draft.base = base;
                    live_changed = true;
                }
            });
            ui.columns(2, |cols| {
                c::input(
                    &mut cols[0],
                    l.t("Название (EN)", "Name (EN)"),
                    &mut draft.name,
                    "My Theme",
                );
                let mut ru = draft.name_ru.clone().unwrap_or_default();
                c::input(
                    &mut cols[1],
                    l.t("Название (RU)", "Name (RU)"),
                    &mut ru,
                    "Моя тема",
                );
                draft.name_ru = (!ru.trim().is_empty()).then_some(ru);
            });

            c::rule(ui);
            let preview_p = draft.palette();
            ui.horizontal_wrapped(|ui| {
                contrast_badge(
                    ui,
                    l.t("Текст/фон", "Text/bg"),
                    themes::contrast(preview_p.text, preview_p.canvas),
                );
                contrast_badge(
                    ui,
                    l.t("Вторич./панель", "Subtle/panel"),
                    themes::contrast(preview_p.subtle, preview_p.panel),
                );
                contrast_badge(
                    ui,
                    l.t("Кнопка", "Button"),
                    themes::contrast(preview_p.on_primary, preview_p.primary),
                );
                contrast_badge(
                    ui,
                    l.t("Мин. WCAG", "Min WCAG"),
                    themes::min_text_contrast(&preview_p),
                );
            });
            c::rule(ui);

            let keys = key_colors(preview_p);
            for pair in keys.chunks(2) {
                ui.columns(2, |cols| {
                    for (col, (key, cur_color)) in cols.iter_mut().zip(pair.iter()) {
                        col.horizontal(|ui| {
                            let mut c32 = *cur_color;
                            if ui.color_edit_button_srgba(&mut c32).changed() {
                                let hex = themes::format_hex_color(c32);
                                set_color_field(&mut draft.colors, key, hex.clone());
                                self.settings.theme_editor.color_inputs.insert(key, hex);
                                live_changed = true;
                            }
                            let entry = self
                                .settings
                                .theme_editor
                                .color_inputs
                                .entry(key)
                                .or_insert_with(|| themes::format_hex_color(*cur_color));
                            let resp = ui.add(
                                egui::TextEdit::singleline(entry)
                                    .desired_width(78.)
                                    .char_limit(7),
                            );
                            if resp.changed() && themes::parse_hex_color(entry.trim()).is_some() {
                                set_color_field(
                                    &mut draft.colors,
                                    key,
                                    entry.trim().to_ascii_lowercase(),
                                );
                                live_changed = true;
                            }
                            ui.label(color_label(l, key));
                        });
                    }
                });
            }

            c::rule(ui);
            c::line(ui, 36., |ui| {
                c::trailing(ui, |ui| {
                    if c::primary(ui, l.t("Сохранить тему", "Save theme"), icon::CHECK).clicked()
                    {
                        save_clicked = true;
                    }
                    if c::quiet(ui, l.cancel()).clicked() {
                        keep_open = false;
                    }
                });
            });
        });

        if live_changed {
            let preview_p = draft.palette();
            let runtime = ThemeRuntime::from_parts(
                preview_p,
                preview_p,
                Some(draft.base.is_dark()),
                draft.density.unwrap_or(self.prefs.density),
                draft.corner_style.unwrap_or(self.prefs.corner_style),
                draft.font_scale.unwrap_or(self.prefs.font_scale),
            );
            tokens::install_runtime(
                ui.ctx(),
                draft.base.appearance(),
                runtime,
                self.prefs.reduce_motion,
            );
        }

        if save_clicked {
            match draft.validate() {
                Ok(()) => {
                    if let Some(dir) = self.themes_dir() {
                        if let Err(e) = themes::save_custom_theme(&dir, &draft) {
                            self.report(e);
                        } else {
                            self.theme_watcher.record_themes_saved(&dir);
                        }
                    }
                    if let Some(existing) = self.custom_themes.iter_mut().find(|t| t.id == draft.id)
                    {
                        *existing = draft.clone();
                    } else {
                        self.custom_themes.push(draft.clone());
                    }
                    self.prefs.theme_preset = draft.preset_key();
                    themes::sync_appearance_base(&mut self.prefs, &self.custom_themes);
                    self.apply_theme_now(ui.ctx());
                    self.persist();
                    self.flash(l.t("Тема сохранена", "Theme saved"));
                    keep_open = false;
                }
                Err(e) => self.report(e),
            }
        }

        if keep_open {
            self.settings.theme_editor.theme = Some(draft);
        }
    }

    pub(in crate::app) fn import_theme_json(&mut self, ctx: &Context, data: dto::Secret) {
        let l = self.prefs.lang;
        match CustomThemeFile::parse_json(data.0.as_bytes()) {
            Ok(theme) => {
                if let Some(dir) = self.themes_dir() {
                    if let Err(e) = themes::save_custom_theme(&dir, &theme) {
                        self.report(e);
                        return;
                    }
                    self.theme_watcher.record_themes_saved(&dir);
                }
                if let Some(slot) = self.custom_themes.iter_mut().find(|t| t.id == theme.id) {
                    *slot = theme.clone();
                } else {
                    self.custom_themes.push(theme.clone());
                }
                self.prefs.theme_preset = theme.preset_key();
                themes::sync_appearance_base(&mut self.prefs, &self.custom_themes);
                self.apply_theme_now(ctx);
                self.persist();
                self.flash(l.t("Тема импортирована", "Theme imported"));
            }
            Err(e) => self.report(e),
        }
    }

    fn resolve_mcp_binary(&self) -> (PathBuf, bool) {
        let exe_name = if cfg!(windows) {
            "throne-mcp.exe"
        } else {
            "throne-mcp"
        };
        let mut candidates = Vec::new();
        if let Backend::Process { executable, .. } = &self.backend
            && let Some(dir) = executable.parent()
        {
            candidates.push(dir.join(exe_name));
        }
        if let Ok(self_exe) = std::env::current_exe()
            && let Some(dir) = self_exe.parent()
        {
            candidates.push(dir.join(exe_name));
        }
        for path in &candidates {
            if path.is_file() {
                return (path.clone(), true);
            }
        }
        let fallback = candidates
            .into_iter()
            .next()
            .unwrap_or_else(|| PathBuf::from(exe_name));
        (fallback, false)
    }

    fn mcp_display_paths(&self) -> (String, Option<bool>, String, Option<PathBuf>) {
        let demo_preview = self.preview.is_some() || self.backend.demo();
        let open_dir = self
            .themes_dir()
            .or_else(|| Options::default_config_dir().map(|d| d.join("themes")));
        if demo_preview {
            let (mcp_cmd, themes_display) = if cfg!(windows) {
                (
                    r"C:\Program Files\ThroneNext\throne-mcp.exe".to_owned(),
                    r"%LOCALAPPDATA%\ThroneNext-UI\themes".to_owned(),
                )
            } else {
                (
                    "/usr/local/bin/throne-mcp".to_owned(),
                    "~/.config/ThroneNext-UI/themes".to_owned(),
                )
            };
            return (mcp_cmd, None, themes_display, open_dir);
        }
        let (mcp_path, found) = self.resolve_mcp_binary();
        let themes_display = open_dir
            .as_ref()
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_default();
        (
            mcp_path.to_string_lossy().into_owned(),
            Some(found),
            themes_display,
            open_dir,
        )
    }

    fn mcp_config_json(&self, mcp_command: &str, mode: McpAccessMode) -> String {
        let mut args = vec!["--mode".to_owned(), mode.cli_value().to_owned()];
        if let Backend::Process {
            data_dir: Some(dir),
            ..
        } = &self.backend
        {
            args.push("--data-dir".to_owned());
            args.push(dir.to_string_lossy().into_owned());
        }
        if args.len() == 2 {
            format!(
                "{{\n  \"mcpServers\": {{\n    \"thronenext\": {{\n      \"command\": {},\n      \"args\": [\"--mode\", {}]\n    }}\n  }}\n}}",
                serde_json::to_string(mcp_command).unwrap_or_default(),
                serde_json::to_string(&args[1]).unwrap_or_default(),
            )
        } else {
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "thronenext": {
                        "command": mcp_command,
                        "args": args,
                    }
                }
            }))
            .unwrap_or_default()
        }
    }

    pub(super) fn mcp_settings(&mut self, ui: &mut Ui) {
        let l = self.prefs.lang;
        let (mcp_cmd, found, themes_display, open_themes_dir) = self.mcp_display_paths();
        let p = Palette::get(ui);

        header(ui, l.t("Агенты и MCP", "Agents & MCP"));
        c::surface(ui, |ui| {
            c::secondary(
                ui,
                l.t(
                    "Подключите ИИ-агента (BB, Claude Code, Codex, Antigravity, Cursor) к throne-mcp для диагностики, разбора правил и живого обновления тем.",
                    "Connect an AI agent (BB, Claude Code, Codex, Antigravity, Cursor) to throne-mcp for diagnostics, routing explanations, and live theme updates.",
                ),
            );
            c::rule(ui);
            c::line(ui, 26., |ui| {
                ui.label(l.t("Сервер MCP", "MCP server"));
                c::trailing(ui, |ui| {
                    let (color, text) = match found {
                        Some(true) => (p.positive, l.t("Найден", "Found")),
                        Some(false) => (p.warning, l.t("Не найден", "Not found")),
                        None => (p.subtle, l.t("Пример пути", "Sample path")),
                    };
                    ui.colored_label(color, text);
                });
            });
            c::caption(ui, mcp_cmd.clone());
            if !themes_display.is_empty() {
                c::rule(ui);
                c::line(ui, 26., |ui| {
                    ui.label(l.t("Папка тем", "Themes folder"));
                    c::trailing(ui, |ui| {
                        if let Some(dir) = &open_themes_dir
                            && c::quiet(ui, l.t("Открыть", "Open")).clicked()
                        {
                            let _ = std::fs::create_dir_all(dir);
                            if !open_directory(dir) {
                                self.report(Issue::File);
                            }
                        }
                    });
                });
                c::caption(ui, themes_display);
            }
        });

        header(ui, l.t("Конфигурация MCP", "MCP configuration"));
        c::surface(ui, |ui| {
            let mut mode = self.settings.theme_editor.mcp_mode;
            c::line(ui, 32., |ui| {
                ui.label(l.t("Режим доступа", "Access mode"));
                c::trailing(ui, |ui| {
                    for &(v, name) in [
                        (McpAccessMode::ReadOnly, McpAccessMode::ReadOnly.label(l)),
                        (McpAccessMode::Themes, McpAccessMode::Themes.label(l)),
                        (McpAccessMode::Full, McpAccessMode::Full.label(l)),
                    ]
                    .iter()
                    .rev()
                    {
                        c::choice(ui, &mut mode, v, name);
                    }
                });
            });
            self.settings.theme_editor.mcp_mode = mode;
            c::caption(ui, mode.summary(l));
            c::rule(ui);
            let json = self.mcp_config_json(&mcp_cmd, mode);
            c::line(ui, 32., |ui| {
                ui.label(l.t("Конфиг JSON для ИИ-клиента", "JSON config for AI client"));
                c::trailing(ui, |ui| {
                    if c::primary(ui, l.t("Копировать JSON", "Copy JSON"), icon::COPY)
                        .on_hover_text(l.t("Копировать MCP-конфиг JSON", "Copy MCP config JSON"))
                        .clicked()
                    {
                        self.copy(&json, false);
                    }
                });
            });
            egui::Frame::new()
                .fill(p.field)
                .stroke(Stroke::new(1_f32, p.line))
                .corner_radius(ThemeRuntime::get(ui.ctx()).radius)
                .inner_margin(egui::Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(
                        egui::Label::new(RichText::new(&json).monospace().size(11.5))
                            .wrap()
                            .selectable(true),
                    );
                });
            c::caption(
                ui,
                l.t(
                    "После изменения ui.json или themes/<id>.json окно применит тему автоматически (в трее опросы отключены).",
                    "After ui.json or themes/<id>.json changes, the window applies the theme live (zero polling in tray).",
                ),
            );
        });
    }
}
