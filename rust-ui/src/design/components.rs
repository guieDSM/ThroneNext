//! Reusable point-sized controls. Custom painting uses the same interaction
//! response for pointer, focus, keyboard activation and accessibility metadata.
use super::tokens::*;
use eframe::egui::{self, *};
use egui_phosphor::regular as icon;

pub fn title(ui: &mut Ui, text: &str) {
    let rt = super::themes::ThemeRuntime::get(ui.ctx());
    ui.label(RichText::new(text).font(medium(rt.title_size)));
}

pub fn section(ui: &mut Ui, text: &str) {
    let rt = super::themes::ThemeRuntime::get(ui.ctx());
    ui.label(RichText::new(text).font(medium(rt.section_size)));
}

pub fn secondary(ui: &mut Ui, text: impl Into<String>) -> Response {
    let rt = super::themes::ThemeRuntime::get(ui.ctx());
    ui.label(
        RichText::new(text)
            .size(rt.body_size)
            .color(Palette::get(ui).subtle),
    )
}

pub fn caption(ui: &mut Ui, text: impl Into<String>) -> Response {
    let rt = super::themes::ThemeRuntime::get(ui.ctx());
    ui.label(
        RichText::new(text)
            .size(rt.caption_size)
            .color(Palette::get(ui).subtle),
    )
}

pub fn rule(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.), Sense::hover());
    ui.painter().hline(
        rect.x_range(),
        rect.center().y,
        Stroke::new(1_f32, Palette::get(ui).line),
    );
}

pub fn line<R>(ui: &mut Ui, height: f32, content: impl FnOnce(&mut Ui) -> R) -> R {
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), height),
        Layout::left_to_right(Align::Center),
        content,
    )
    .inner
}

pub fn trailing<R>(ui: &mut Ui, content: impl FnOnce(&mut Ui) -> R) -> R {
    ui.with_layout(Layout::right_to_left(Align::Center), content)
        .inner
}

pub fn surface<R>(ui: &mut Ui, content: impl FnOnce(&mut Ui) -> R) -> R {
    let rt = super::themes::ThemeRuntime::get(ui.ctx());
    Frame::new()
        .fill(Palette::get(ui).panel)
        .inner_margin(Margin::symmetric(16, 8))
        .corner_radius(rt.group_radius)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            content(ui)
        })
        .inner
}

pub fn field_label(ui: &mut Ui, text: &str) -> Response {
    ui.label(RichText::new(text).font(medium(size::BODY)))
}

/// A compact menu that keeps its width even for user-supplied labels.
pub fn combo<T: Copy + PartialEq>(
    ui: &mut Ui,
    id: impl std::hash::Hash,
    value: &mut T,
    entries: &[(T, &str)],
    width: f32,
) -> bool {
    let before = *value;
    let label = entries
        .iter()
        .find_map(|(k, l)| (*k == *value).then_some(*l))
        .unwrap_or_default();
    egui::ComboBox::from_id_salt(id)
        .width(width)
        .truncate()
        .selected_text(label)
        .show_ui(ui, |ui| {
            ui.style_mut().wrap_mode = Some(TextWrapMode::Truncate);
            ui.set_width(width.clamp(175., 460.));
            // ComboBox already owns its scroll area. Reserve the extent of
            // all choices and lay out only the rows inside that viewport.
            let stride = layout::CONTROL + ui.spacing().item_spacing.y;
            let count = entries.len();
            let start = ui.cursor().top();
            let first = (((ui.clip_rect().top() - start) / stride).floor() as usize)
                .saturating_sub(1)
                .min(count);
            let end = (((ui.clip_rect().bottom() - start) / stride).ceil() as usize)
                .saturating_add(1)
                .min(count);
            ui.set_min_height((count as f32 * stride - ui.spacing().item_spacing.y).max(0.));
            ui.add_space(first as f32 * stride);
            ui.skip_ahead_auto_ids(first);
            for &(key, name) in &entries[first..end] {
                let item = ui.add_sized(
                    [ui.available_width(), layout::CONTROL],
                    Button::selectable(key == *value, name).truncate(),
                );
                if item.clicked() {
                    *value = key;
                    ui.close();
                }
                if name.chars().count() > 22 {
                    item.on_hover_text(name);
                }
            }
        });
    *value != before
}

pub fn pair(ui: &Ui, rect: Rect, title: &str, detail: &str, selected: bool) -> bool {
    let p = Palette::get(ui);
    let cut = clipped(
        ui,
        rect.translate(vec2(0., -9.)),
        title,
        medium(size::LABEL),
        if selected { p.tint } else { p.text },
        Align::LEFT,
    );
    clipped(
        ui,
        rect.translate(vec2(0., 10.)),
        detail,
        body(size::CAPTION),
        p.subtle,
        Align::LEFT,
    ) || cut
}

pub fn column(rect: Rect, start: f32, width: f32) -> Rect {
    Rect::from_min_size(
        pos2(rect.left() + start, rect.top()),
        vec2(width.max(0.), rect.height()),
    )
}

pub fn input(ui: &mut Ui, label: &str, value: &mut String, hint: &str) -> Response {
    field(ui, label, value, hint, false)
}

pub fn field(ui: &mut Ui, label: &str, value: &mut String, hint: &str, secret: bool) -> Response {
    let name = field_label(ui, label);
    ui.add(
        TextEdit::singleline(value)
            .password(secret)
            .hint_text(hint)
            .margin(Margin::symmetric(10, 7))
            .desired_width(ui.available_width()),
    )
    .labelled_by(name.id)
}

pub fn multi(ui: &mut Ui, label: &str, value: &mut String, rows: usize) -> Response {
    let name = field_label(ui, label);
    ui.add(
        TextEdit::multiline(value)
            .font(TextStyle::Monospace)
            .margin(Margin::symmetric(10, 8))
            .desired_rows(rows)
            .desired_width(ui.available_width()),
    )
    .labelled_by(name.id)
}

pub fn glyph(ui: &mut Ui, icon: &str, pt: f32, color: Color32) -> Response {
    ui.add(Label::new(RichText::new(icon).font(icon_font(pt)).color(color)).selectable(false))
}

pub fn focus(ui: &Ui, r: &Response, radius: u8) {
    if r.has_focus() && !r.is_pointer_button_down_on() {
        ui.painter().rect_stroke(
            r.rect.expand(2.),
            radius,
            Stroke::new(layout::FOCUS, Palette::get(ui).tint),
            StrokeKind::Outside,
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Primary,
    Default,
    Quiet,
    Destructive,
    Danger,
    Selected,
}

pub fn button(ui: &mut Ui, label: &str, symbol: &str, kind: Kind) -> Response {
    let is_icon = label.is_empty();
    let p = Palette::get(ui);
    let rt = super::themes::ThemeRuntime::get(ui.ctx());
    let radius = rt.radius;
    let height = rt.control;
    let galley = ui
        .painter()
        .layout_no_wrap(label.into(), medium(rt.body_size), p.text);
    let gap = if symbol.is_empty() || is_icon { 0. } else { 6. };
    let icon_width = if symbol.is_empty() { 0. } else { layout::ICON };
    let width = if is_icon {
        height
    } else {
        galley.size().x.ceil() + if kind == Kind::Quiet { 16. } else { 24. } + icon_width + gap
    };
    let (rect, r) = ui.allocate_exact_size(vec2(width, height), Sense::click());
    if !is_icon {
        r.widget_info(|| WidgetInfo::labeled(WidgetType::Button, ui.is_enabled(), label));
    }
    let pressed = r.is_pointer_button_down_on();
    let hover = r.hovered();
    let (bg, fg) = match kind {
        Kind::Primary => (p.primary, p.on_primary),
        Kind::Danger => (p.danger, super::themes::best_on_color(p.danger)),
        Kind::Default => (
            if pressed {
                p.pressed
            } else if hover {
                p.hovered
            } else {
                p.field
            },
            p.text,
        ),
        Kind::Selected => (p.selected, p.tint),
        Kind::Quiet | Kind::Destructive => (
            if pressed {
                p.pressed
            } else if hover {
                p.hovered
            } else {
                Color32::TRANSPARENT
            },
            if kind == Kind::Destructive {
                p.error
            } else if is_icon && !hover {
                p.subtle
            } else {
                p.tint
            },
        ),
    };
    let b = if pressed { rect.shrink(0.8) } else { rect };
    if bg != Color32::TRANSPARENT {
        let color = if matches!(kind, Kind::Primary | Kind::Danger) {
            bg.gamma_multiply(if pressed {
                0.76
            } else if hover {
                0.91
            } else {
                1.
            })
        } else {
            bg
        };
        ui.painter().rect_filled(b, radius, color);
    }
    if kind == Kind::Default {
        ui.painter()
            .rect_stroke(b, radius, Stroke::new(1_f32, p.outline), StrokeKind::Inside);
    }
    let x = rect.center().x - (galley.size().x + icon_width + gap) / 2.;
    if !symbol.is_empty() {
        ui.painter().text(
            pos2(x + icon_width / 2., rect.center().y),
            Align2::CENTER_CENTER,
            symbol,
            icon_font(layout::ICON),
            fg,
        );
    }
    if !is_icon {
        let pos = pos2(x + icon_width + gap, rect.center().y - galley.size().y / 2.);
        ui.painter()
            .galley_with_override_text_color(pos, galley, fg);
    }
    focus(ui, &r, radius);
    r.on_hover_cursor(CursorIcon::PointingHand)
}

pub fn primary(ui: &mut Ui, label: &str, symbol: &str) -> Response {
    button(ui, label, symbol, Kind::Primary)
}
pub fn plain(ui: &mut Ui, label: &str, symbol: &str) -> Response {
    button(ui, label, symbol, Kind::Default)
}
pub fn quiet(ui: &mut Ui, label: &str) -> Response {
    button(ui, label, "", Kind::Quiet)
}
pub fn tool(ui: &mut Ui, symbol: &str, label: &str) -> Response {
    let r = button(ui, "", symbol, Kind::Quiet);
    r.widget_info(|| WidgetInfo::labeled(WidgetType::Button, ui.is_enabled(), label));
    r.on_hover_text(label)
}

pub fn search(
    ui: &mut Ui,
    lang: crate::i18n::Lang,
    value: &mut String,
    hint: &str,
    width: f32,
    wants_focus: &mut bool,
) -> Response {
    let p = Palette::get(ui);
    let id = ui.next_auto_id().with("search");
    let active = ui.memory(|m| m.has_focus(id));
    let stroke = if active {
        Stroke::new(1.5_f32, p.tint)
    } else {
        Stroke::new(1_f32, p.outline)
    };
    let rt = super::themes::ThemeRuntime::get(ui.ctx());
    Frame::new()
        .fill(p.field)
        .stroke(stroke)
        .inner_margin(Margin::symmetric(9, 0))
        .corner_radius(rt.radius)
        .show(ui, |ui| {
            ui.set_width((width - 21.).max(64.));
            line(ui, rt.control, |ui| {
                glyph(ui, icon::MAGNIFYING_GLASS, 17., p.subtle);
                let mut r = ui.add(
                    TextEdit::singleline(value)
                        .id(id)
                        .char_limit(1024)
                        .desired_width((ui.available_width() - 25.).max(32.))
                        .margin(Margin::ZERO)
                        .frame(false)
                        .hint_text(hint),
                );
                if std::mem::take(wants_focus) {
                    r.request_focus();
                }
                if !value.is_empty() {
                    let clear = ui.add(
                        Button::new(
                            RichText::new(icon::X_CIRCLE)
                                .font(icon_font(16.))
                                .color(p.subtle),
                        )
                        .frame(false)
                        .min_size(vec2(16., 18.)),
                    );
                    clear.widget_info(|| {
                        WidgetInfo::labeled(
                            WidgetType::Button,
                            ui.is_enabled(),
                            lang.t("Очистить поиск", "Clear search"),
                        )
                    });
                    if clear.clicked() {
                        value.clear();
                        r.request_focus();
                        r.mark_changed();
                    }
                }
                r
            })
        })
        .inner
}

pub fn toggle(ui: &mut Ui, label: &str, on: &mut bool) -> Response {
    let p = Palette::get(ui);
    let (rect, mut r) = ui.allocate_exact_size(vec2(40., 30.), Sense::click());
    if r.clicked() {
        *on = !*on;
        r.mark_changed();
    }
    r.widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, ui.is_enabled(), *on, label));
    let time = ui.style().animation_time;
    let t = if time > 0. && !r.clicked_by(PointerButton::Secondary) {
        ui.ctx()
            .animate_bool_with_time(r.id.with("knob"), *on, time)
    } else {
        f32::from(*on)
    };
    let rail = Rect::from_center_size(rect.center(), vec2(38., 22.));
    let fill = p.track.lerp_to_gamma(p.primary, t);
    ui.painter().rect_filled(rail, 11, fill);
    let center = pos2(rail.left() + 11. + 16. * t, rail.center().y);
    ui.painter()
        .circle_filled(center + vec2(0., 1.), 9., p.shadow);
    let knob_on = if super::themes::contrast(p.knob, p.primary) < 2.0 {
        p.on_primary
    } else {
        p.knob
    };
    let knob = p.knob.lerp_to_gamma(knob_on, t);
    ui.painter().circle_filled(
        center,
        if r.is_pointer_button_down_on() {
            8.
        } else {
            9.
        },
        knob,
    );
    if r.hovered() {
        ui.painter().rect_stroke(
            rail,
            11,
            Stroke::new(1_f32, p.subtle.gamma_multiply(0.4)),
            StrokeKind::Inside,
        );
    }
    focus(ui, &r, 11);
    r.on_hover_cursor(CursorIcon::PointingHand)
}

pub fn checkbox(ui: &mut Ui, checked: &mut bool, text: impl Into<WidgetText>) -> Response {
    let p = Palette::get(ui);
    let enabled = ui.is_enabled();
    let label = text.into();
    let max_text = (ui.available_width() - 26.).max(40.);
    let galley = label.into_galley(ui, Some(TextWrapMode::Wrap), max_text, TextStyle::Body);
    let size = vec2(24. + galley.size().x, galley.size().y.max(22.));
    let (rect, mut r) = ui.allocate_exact_size(size, Sense::click());
    if r.clicked() {
        *checked = !*checked;
        r.mark_changed();
    }
    r.widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, enabled, *checked, galley.text()));
    let alpha = if enabled { 1.0 } else { 0.45 };
    let box_rect = Rect::from_center_size(pos2(rect.left() + 8., rect.center().y), vec2(16., 16.));
    let radius = CornerRadius::same(4);
    let pressed = r.is_pointer_button_down_on();
    if *checked {
        let fill = if pressed {
            p.primary.gamma_multiply(0.82 * alpha)
        } else {
            p.primary.gamma_multiply(alpha)
        };
        ui.painter().rect_filled(box_rect, radius, fill);
        let mark = [
            pos2(box_rect.left() + 3.8, box_rect.center().y + 0.3),
            pos2(box_rect.left() + 6.7, box_rect.bottom() - 4.3),
            pos2(box_rect.right() - 3.6, box_rect.top() + 4.4),
        ];
        ui.painter().add(Shape::line(
            mark.to_vec(),
            Stroke::new(1.8_f32, p.on_primary.gamma_multiply(alpha)),
        ));
    } else {
        let fill = if pressed {
            p.pressed
        } else if r.hovered() && enabled {
            p.hovered
        } else {
            p.field
        };
        let border = if r.hovered() && enabled {
            p.tint
        } else {
            p.outline
        };
        ui.painter()
            .rect_filled(box_rect, radius, fill.gamma_multiply(alpha));
        ui.painter().rect_stroke(
            box_rect,
            radius,
            Stroke::new(1_f32, border.gamma_multiply(alpha)),
            StrokeKind::Inside,
        );
    }
    let text_pos = pos2(rect.left() + 24., rect.center().y - galley.size().y / 2.);
    let text_color = if enabled { p.text } else { p.subtle };
    ui.painter()
        .galley(text_pos, galley, text_color.gamma_multiply(alpha));
    if r.has_focus() && !pressed {
        ui.painter().rect_stroke(
            box_rect.expand(2.),
            6,
            Stroke::new(layout::FOCUS, p.tint),
            StrokeKind::Outside,
        );
    }
    r.on_hover_cursor(CursorIcon::PointingHand)
}

pub fn caret_icon(ui: &mut Ui, openness: f32, response: &Response) {
    let p = Palette::get(ui);
    let color = if response.hovered() { p.tint } else { p.subtle };
    let symbol = if openness > 0.5 {
        icon::CARET_DOWN
    } else {
        icon::CARET_RIGHT
    };
    ui.painter().text(
        response.rect.center(),
        Align2::CENTER_CENTER,
        symbol,
        icon_font(14.),
        color,
    );
}

pub fn switch_line(ui: &mut Ui, label: &str, on: &mut bool) -> bool {
    line(ui, 34., |ui| {
        ui.label(label);
        trailing(ui, |ui| toggle(ui, label, on).changed())
    })
}

pub fn choice<T: Copy + PartialEq>(ui: &mut Ui, current: &mut T, value: T, label: &str) -> bool {
    let r = button(
        ui,
        label,
        "",
        if *current == value {
            Kind::Selected
        } else {
            Kind::Quiet
        },
    );
    if r.clicked() && *current != value {
        *current = value;
        true
    } else {
        false
    }
}

pub fn clipped(
    ui: &Ui,
    rect: Rect,
    text: &str,
    font: FontId,
    color: Color32,
    align: Align,
) -> bool {
    if rect.width() <= 0.0 {
        return true;
    }
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), font, color);
    job.wrap.max_width = rect.width().floor();
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    let galley = ui.painter().layout_job(job);
    let cut = galley.elided;
    let origin = Align2([align, Align::Center])
        .align_size_within_rect(galley.size(), rect)
        .min;
    ui.painter()
        .with_clip_rect(ui.clip_rect().intersect(rect))
        .galley(origin, galley, color);
    cut
}

pub fn row_background(ui: &Ui, r: &Response, selected: bool) {
    let p = Palette::get(ui);
    let radius = super::themes::ThemeRuntime::get(ui.ctx()).radius;
    let bg = if r.is_pointer_button_down_on() {
        p.pressed
    } else if selected {
        p.selected
    } else if r.hovered() {
        p.hovered
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(r.rect, radius, bg);
    focus(ui, r, radius);
}

pub fn action_row(ui: &mut Ui, symbol: &str, label: &str, value: &str) -> Response {
    let p = Palette::get(ui);
    let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), 40.), Sense::click());
    row_background(ui, &r, false);
    r.widget_info(|| {
        WidgetInfo::labeled(
            WidgetType::Button,
            ui.is_enabled(),
            format!("{label} {value}"),
        )
    });
    let y = rect.center().y;
    ui.painter().text(
        pos2(rect.left() + 14., y),
        Align2::CENTER_CENTER,
        symbol,
        icon_font(19.),
        p.subtle,
    );
    let width = (rect.width() - 74.).max(0.);
    let details = ui
        .painter()
        .layout_no_wrap(value.to_owned(), medium(size::LABEL), p.text);
    let value_width = (details.size().x.ceil() + 1.).min(width * 0.60);
    let label_cut = clipped(
        ui,
        column(rect, 34., width - value_width),
        label,
        body(size::LABEL),
        p.text,
        Align::LEFT,
    );
    let cut = clipped(
        ui,
        column(rect, rect.width() - 28. - value_width, value_width),
        value,
        medium(size::LABEL),
        p.text,
        Align::RIGHT,
    );
    ui.painter().text(
        pos2(rect.right() - 9., y),
        Align2::CENTER_CENTER,
        icon::CARET_RIGHT,
        icon_font(14.),
        p.subtle,
    );
    let r = r.on_hover_cursor(CursorIcon::PointingHand);
    if cut || label_cut {
        r.on_hover_text(format!("{label}\n{value}"))
    } else {
        r
    }
}

pub fn empty(ui: &mut Ui, symbol: &str, headline: &str, message: &str) {
    let p = Palette::get(ui);
    ui.vertical_centered(|ui| {
        ui.add_space(36.);
        glyph(ui, symbol, 36., p.subtle);
        ui.add_space(4.);
        section(ui, headline);
        secondary(ui, message);
        ui.add_space(12.);
    });
}
