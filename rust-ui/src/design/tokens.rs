//! Logical points, opaque surfaces and a small set of semantic colors.
//! Rendering code only needs palette roles, never raw RGB values.
use eframe::egui::{
    self, Color32, FontData, FontDefinitions, FontFamily, FontId, Stroke, TextStyle, Theme,
};
use serde::{Deserialize, Serialize};

pub mod layout {
    pub const SIDEBAR: f32 = 212.0;
    pub const RAIL: f32 = 68.0;
    pub const COMPACT: f32 = 880.0;
    pub const MAX_CONTENT: f32 = 940.0;
    pub const OUTER: i8 = 32;
    pub const COMPACT_OUTER: i8 = 20;
    pub const ROW: f32 = 52.0;
    pub const DENSE: f32 = 34.0;
    pub const CONTROL: f32 = 32.0;
    pub const ICON: f32 = 18.0;
    pub const RADIUS: u8 = 8;
    pub const GROUP_RADIUS: u8 = 12;
    pub const DIALOG_RADIUS: u8 = 16;
    pub const FOCUS: f32 = 2.0;
    pub const MOTION: f32 = 0.16;
    pub const MIN: [f32; 2] = [720., 520.];
    pub const INITIAL: [f32; 2] = [1016., 704.];
}

pub mod size {
    pub const CAPTION: f32 = 12.5;
    pub const BODY: f32 = 14.0;
    pub const LABEL: f32 = 15.0;
    pub const SECTION: f32 = 17.0;
    pub const VALUE: f32 = 21.0;
    pub const TITLE: f32 = 26.0;
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

impl Appearance {
    pub const fn preset_id(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "apple-light",
            Self::Dark => "apple-dark",
        }
    }
    pub fn preference(self) -> egui::ThemePreference {
        match self {
            Self::System => egui::ThemePreference::System,
            Self::Light => egui::ThemePreference::Light,
            Self::Dark => egui::ThemePreference::Dark,
        }
    }
}

pub(crate) const fn rgb(color: u32) -> Color32 {
    Color32::from_rgb((color >> 16) as u8, (color >> 8) as u8, color as u8)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    pub canvas: Color32,
    pub rail: Color32,
    pub panel: Color32,
    pub field: Color32,
    pub line: Color32,
    pub outline: Color32,
    pub text: Color32,
    pub subtle: Color32,
    pub tint: Color32,
    pub primary: Color32,
    pub on_primary: Color32,
    pub hovered: Color32,
    pub pressed: Color32,
    pub selected: Color32,
    pub positive: Color32,
    pub positive_bg: Color32,
    pub warning: Color32,
    pub error: Color32,
    pub danger: Color32,
    pub up: Color32,
    pub down: Color32,
    pub track: Color32,
    pub knob: Color32,
    pub shadow: Color32,
}

impl Palette {
    pub const LIGHT: Self = Self {
        canvas: rgb(0xfcfcfd),
        rail: rgb(0xeff2f6),
        panel: rgb(0xf3f5f8),
        field: rgb(0xfefefe),
        line: rgb(0xdde1e7),
        outline: rgb(0xc7cdd6),
        text: rgb(0x191d24),
        subtle: rgb(0x596371),
        tint: rgb(0x135bbb),
        primary: rgb(0x1466ce),
        on_primary: rgb(0xfefeff),
        hovered: rgb(0xe6ebf1),
        pressed: rgb(0xd7e0eb),
        selected: rgb(0xdceafa),
        positive: rgb(0x107345),
        positive_bg: rgb(0xdef3e7),
        warning: rgb(0x945204),
        error: rgb(0xb2272f),
        danger: rgb(0xb92530),
        up: rgb(0x0a796d),
        down: rgb(0x1764ca),
        track: rgb(0x808996),
        knob: rgb(0xfefefe),
        shadow: Color32::from_black_alpha(32),
    };
    pub const DARK: Self = Self {
        canvas: rgb(0x1b1d21),
        rail: rgb(0x15171b),
        panel: rgb(0x24272d),
        field: rgb(0x2c3036),
        line: rgb(0x373b43),
        outline: rgb(0x474d58),
        text: rgb(0xf1f3f6),
        subtle: rgb(0xb0b8c4),
        tint: rgb(0x88bcff),
        primary: rgb(0x246ccc),
        on_primary: rgb(0xfefeff),
        hovered: rgb(0x30353d),
        pressed: rgb(0x3a414c),
        selected: rgb(0x213e62),
        positive: rgb(0x62d8a0),
        positive_bg: rgb(0x173f32),
        warning: rgb(0xffc174),
        error: rgb(0xff8e92),
        danger: rgb(0xb92c38),
        up: rgb(0x67d2c0),
        down: rgb(0x80b8ff),
        track: rgb(0x727b89),
        knob: rgb(0xfefefe),
        shadow: Color32::from_black_alpha(88),
    };

    pub fn get(ui: &egui::Ui) -> Self {
        super::themes::ThemeRuntime::get(ui.ctx()).active_palette(ui.visuals().dark_mode)
    }

    pub fn from_ctx(ctx: &egui::Context) -> Self {
        let dark = ctx.style().visuals.dark_mode;
        super::themes::ThemeRuntime::get(ctx).active_palette(dark)
    }
}

pub fn medium(pt: f32) -> FontId {
    FontId::new(pt, FontFamily::Name("medium".into()))
}
pub fn body(pt: f32) -> FontId {
    FontId::proportional(pt)
}
pub fn icon_font(pt: f32) -> FontId {
    FontId::new(pt, FontFamily::Name("phosphor".into()))
}

pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    let mut medium_keys = fonts.families[&FontFamily::Proportional].clone();
    for (name, paths) in [
        (
            "regular",
            &[
                r"C:\Windows\Fonts\segoeui.ttf",
                "/System/Library/Fonts/Supplemental/Arial.ttf",
                "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            ][..],
        ),
        (
            "medium",
            &[
                r"C:\Windows\Fonts\seguisb.ttf",
                "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
                "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            ][..],
        ),
        (
            "fixed",
            &[
                r"C:\Windows\Fonts\consola.ttf",
                "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            ][..],
        ),
    ] {
        if let Some(bytes) = paths.iter().find_map(|path| std::fs::read(path).ok()) {
            fonts
                .font_data
                .insert(name.to_owned(), FontData::from_owned(bytes).into());
            let list = match name {
                "medium" => &mut medium_keys,
                "fixed" => fonts.families.entry(FontFamily::Monospace).or_default(),
                _ => fonts.families.entry(FontFamily::Proportional).or_default(),
            };
            list.insert(0, name.to_owned());
        }
    }
    fonts
        .families
        .insert(FontFamily::Name("medium".into()), medium_keys);
    fonts.font_data.insert(
        "phosphor".into(),
        egui_phosphor::Variant::Regular.font_data().into(),
    );
    fonts
        .families
        .insert(FontFamily::Name("phosphor".into()), vec!["phosphor".into()]);
    ctx.set_fonts(fonts);
}

pub fn install_style(ctx: &egui::Context, theme: Appearance, reduce_motion: bool) {
    install_runtime(
        ctx,
        theme,
        super::themes::ThemeRuntime::default(),
        reduce_motion,
    );
}

pub fn install_runtime(
    ctx: &egui::Context,
    theme: Appearance,
    runtime: super::themes::ThemeRuntime,
    reduce_motion: bool,
) {
    ctx.data_mut(|d| d.insert_temp(super::themes::ThemeRuntime::id(), runtime));
    for (mode, p) in [(Theme::Light, runtime.light), (Theme::Dark, runtime.dark)] {
        let mut style = mode.default_style();
        style
            .text_styles
            .insert(TextStyle::Body, body(runtime.body_size));
        style
            .text_styles
            .insert(TextStyle::Button, body(runtime.body_size));
        style
            .text_styles
            .insert(TextStyle::Small, body(runtime.caption_size));
        style
            .text_styles
            .insert(TextStyle::Heading, medium(runtime.title_size));
        style
            .text_styles
            .insert(TextStyle::Monospace, FontId::monospace(13. * runtime.scale));
        style.spacing.item_spacing = egui::vec2(runtime.item_gap[0], runtime.item_gap[1]);
        style.spacing.button_padding = egui::vec2(11., 6.);
        style.spacing.interact_size = egui::vec2(30., runtime.control);
        style.spacing.menu_margin = egui::Margin::same(6);
        style.spacing.combo_width = 122.;
        style.spacing.icon_width = 16.;
        style.spacing.scroll.bar_width = 7.;
        style.animation_time = if reduce_motion { 0. } else { layout::MOTION };
        style.interaction.tooltip_delay = 0.42;
        let v = &mut style.visuals;
        v.panel_fill = p.canvas;
        v.window_fill = p.field;
        v.window_stroke = Stroke::NONE;
        v.window_corner_radius = runtime.dialog_radius.into();
        v.menu_corner_radius = runtime.group_radius.into();
        v.popup_shadow = egui::epaint::Shadow {
            offset: [0, 5],
            blur: 20,
            spread: 1,
            color: p.shadow,
        };
        v.window_shadow = egui::epaint::Shadow {
            offset: [0, 10],
            blur: 36,
            spread: 1,
            color: p.shadow,
        };
        v.hyperlink_color = p.tint;
        v.faint_bg_color = p.panel;
        v.extreme_bg_color = p.field;
        v.text_edit_bg_color = Some(p.field);
        v.code_bg_color = p.panel;
        v.weak_text_color = Some(p.subtle);
        v.error_fg_color = p.error;
        v.warn_fg_color = p.warning;
        v.selection.bg_fill = p.selected;
        v.selection.stroke = Stroke::new(1.6_f32, p.tint);
        v.slider_trailing_fill = true;
        v.interact_cursor = Some(egui::CursorIcon::PointingHand);
        for (widget, bg, border) in [
            (&mut v.widgets.noninteractive, p.panel, p.line),
            (&mut v.widgets.inactive, p.field, p.outline),
            (&mut v.widgets.hovered, p.hovered, p.outline),
            (&mut v.widgets.active, p.pressed, p.tint),
            (&mut v.widgets.open, p.selected, p.tint),
        ] {
            widget.bg_fill = bg;
            widget.weak_bg_fill = bg;
            widget.bg_stroke = Stroke::new(1_f32, border);
            widget.fg_stroke = Stroke::new(1.5_f32, p.text);
            widget.corner_radius = runtime.radius.into();
            widget.expansion = 0.;
        }
        ctx.set_style_of(mode, style);
    }
    let pref = match runtime.forced_dark {
        Some(true) => egui::ThemePreference::Dark,
        Some(false) => egui::ThemePreference::Light,
        None => theme.preference(),
    };
    ctx.set_theme(pref);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn luminance(c: Color32) -> f64 {
        let channel = |n: u8| {
            let x = n as f64 / 255.;
            if x <= 0.04045 {
                x / 12.92
            } else {
                ((x + 0.055) / 1.055).powf(2.4)
            }
        };
        channel(c.r()) * 0.2126 + channel(c.g()) * 0.7152 + channel(c.b()) * 0.0722
    }
    fn contrast(a: Color32, b: Color32) -> f64 {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }
    #[test]
    fn normal_text_contrast() {
        for p in [Palette::LIGHT, Palette::DARK] {
            for bg in [p.canvas, p.rail, p.panel, p.field] {
                for fg in [p.text, p.subtle, p.tint, p.positive, p.error, p.warning] {
                    let ratio = contrast(fg, bg);
                    assert!(ratio >= 4.5, "{fg:?} over {bg:?}: {ratio}");
                }
            }
            for bg in [p.primary, p.danger] {
                assert!(contrast(p.on_primary, bg) >= 4.5);
            }
            assert!(contrast(p.tint, p.selected) >= 4.5);
            assert!(contrast(p.positive, p.positive_bg) >= 4.5);
        }
    }
}
