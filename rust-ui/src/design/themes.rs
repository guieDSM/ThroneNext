//! Curated built-in themes, validated custom theme files, WCAG 2.1 contrast
//! checks, accent derivation, runtime metrics, and idle-free hot-reload.
use super::tokens::{Appearance, Palette, layout, rgb, size};
use crate::{
    core_client::dto,
    files::{is_reparse, open_regular_nofollow},
    i18n::Lang,
    preferences::{Preferences, atomic_write},
    validation::{Checked, Issue},
};
use eframe::egui::{self, Color32};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

pub const MAX_THEME_BYTES: u64 = 32 * 1024;
pub const MAX_CUSTOM_THEMES: usize = 64;
pub const SYSTEM_PRESET: &str = "system";
pub const CUSTOM_PREFIX: &str = "custom:";

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BaseMode {
    Light,
    #[default]
    Dark,
}

impl BaseMode {
    pub const fn is_dark(self) -> bool {
        matches!(self, Self::Dark)
    }
    pub const fn appearance(self) -> Appearance {
        match self {
            Self::Light => Appearance::Light,
            Self::Dark => Appearance::Dark,
        }
    }
    pub const fn base_palette(self) -> Palette {
        match self {
            Self::Light => Palette::LIGHT,
            Self::Dark => Palette::DARK,
        }
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Density {
    Compact,
    #[default]
    Standard,
    Comfortable,
}

impl Density {
    pub const ALL: [Self; 3] = [Self::Compact, Self::Standard, Self::Comfortable];

    pub const fn label(self, l: Lang) -> &'static str {
        match self {
            Self::Compact => l.t("Компактный", "Compact"),
            Self::Standard => l.t("Стандартный", "Standard"),
            Self::Comfortable => l.t("Просторный", "Comfortable"),
        }
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CornerStyle {
    Sharp,
    #[default]
    Apple,
    Soft,
}

impl CornerStyle {
    pub const ALL: [Self; 3] = [Self::Sharp, Self::Apple, Self::Soft];

    pub const fn label(self, l: Lang) -> &'static str {
        match self {
            Self::Sharp => l.t("Чёткие", "Sharp"),
            Self::Apple => "Apple",
            Self::Soft => l.t("Мягкие", "Soft"),
        }
    }

    pub const fn radii(self) -> (u8, u8, u8) {
        match self {
            Self::Sharp => (4, 6, 10),
            Self::Apple => (8, 12, 16),
            Self::Soft => (12, 16, 20),
        }
    }
}

/// Optional hex overrides matching the shared `themes/<id>.json` schema v1.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ThemeColors {
    pub canvas: Option<String>,
    pub rail: Option<String>,
    pub panel: Option<String>,
    pub field: Option<String>,
    pub line: Option<String>,
    pub outline: Option<String>,
    pub text: Option<String>,
    pub subtle: Option<String>,
    pub tint: Option<String>,
    pub primary: Option<String>,
    pub on_primary: Option<String>,
    pub hovered: Option<String>,
    pub pressed: Option<String>,
    pub selected: Option<String>,
    pub positive: Option<String>,
    pub positive_bg: Option<String>,
    pub warning: Option<String>,
    pub error: Option<String>,
    pub danger: Option<String>,
    pub up: Option<String>,
    pub down: Option<String>,
    pub track: Option<String>,
    pub knob: Option<String>,
    pub shadow_alpha: Option<u8>,
}

impl ThemeColors {
    pub fn from_palette(p: Palette) -> Self {
        let hex = |c: Color32| Some(format_hex_color(c));
        Self {
            canvas: hex(p.canvas),
            rail: hex(p.rail),
            panel: hex(p.panel),
            field: hex(p.field),
            line: hex(p.line),
            outline: hex(p.outline),
            text: hex(p.text),
            subtle: hex(p.subtle),
            tint: hex(p.tint),
            primary: hex(p.primary),
            on_primary: hex(p.on_primary),
            hovered: hex(p.hovered),
            pressed: hex(p.pressed),
            selected: hex(p.selected),
            positive: hex(p.positive),
            positive_bg: hex(p.positive_bg),
            warning: hex(p.warning),
            error: hex(p.error),
            danger: hex(p.danger),
            up: hex(p.up),
            down: hex(p.down),
            track: hex(p.track),
            knob: hex(p.knob),
            shadow_alpha: Some(p.shadow.a()),
        }
    }

    pub fn validate(&self) -> Checked<()> {
        for field in [
            &self.canvas,
            &self.rail,
            &self.panel,
            &self.field,
            &self.line,
            &self.outline,
            &self.text,
            &self.subtle,
            &self.tint,
            &self.primary,
            &self.on_primary,
            &self.hovered,
            &self.pressed,
            &self.selected,
            &self.positive,
            &self.positive_bg,
            &self.warning,
            &self.error,
            &self.danger,
            &self.up,
            &self.down,
            &self.track,
            &self.knob,
        ] {
            if let Some(hex) = field
                && parse_hex_color(hex).is_none()
            {
                return Err(Issue::Json);
            }
        }
        Ok(())
    }

    pub fn apply_to(&self, base: Palette) -> Palette {
        let pick = |opt: &Option<String>, fallback: Color32| {
            opt.as_deref().and_then(parse_hex_color).unwrap_or(fallback)
        };
        let alpha = self.shadow_alpha.unwrap_or_else(|| base.shadow.a());
        Palette {
            canvas: pick(&self.canvas, base.canvas),
            rail: pick(&self.rail, base.rail),
            panel: pick(&self.panel, base.panel),
            field: pick(&self.field, base.field),
            line: pick(&self.line, base.line),
            outline: pick(&self.outline, base.outline),
            text: pick(&self.text, base.text),
            subtle: pick(&self.subtle, base.subtle),
            tint: pick(&self.tint, base.tint),
            primary: pick(&self.primary, base.primary),
            on_primary: pick(&self.on_primary, base.on_primary),
            hovered: pick(&self.hovered, base.hovered),
            pressed: pick(&self.pressed, base.pressed),
            selected: pick(&self.selected, base.selected),
            positive: pick(&self.positive, base.positive),
            positive_bg: pick(&self.positive_bg, base.positive_bg),
            warning: pick(&self.warning, base.warning),
            error: pick(&self.error, base.error),
            danger: pick(&self.danger, base.danger),
            up: pick(&self.up, base.up),
            down: pick(&self.down, base.down),
            track: pick(&self.track, base.track),
            knob: pick(&self.knob, base.knob),
            shadow: Color32::from_black_alpha(alpha),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomThemeFile {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub name_ru: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    pub base: BaseMode,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub colors: ThemeColors,
    #[serde(default)]
    pub density: Option<Density>,
    #[serde(default)]
    pub corner_style: Option<CornerStyle>,
    #[serde(default)]
    pub font_scale: Option<u16>,
}

/// Alternate schema emitted by `throne-mcp` (`ThemeDefinition`):
/// uses `mode` ("light"|"dark"), optional `base` preset ID, and `palette`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct McpThemeFile {
    schema_version: u32,
    id: String,
    name: String,
    #[serde(default)]
    name_ru: Option<String>,
    #[serde(default)]
    author: Option<String>,
    mode: BaseMode,
    #[serde(default)]
    base: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    palette: ThemeColors,
    #[serde(default)]
    density: Option<Density>,
    #[serde(default)]
    corner_style: Option<CornerStyle>,
    #[serde(default)]
    font_scale: Option<u16>,
}

impl McpThemeFile {
    fn into_custom(self) -> Checked<CustomThemeFile> {
        let base_palette = match self.base.as_deref() {
            None => self.mode.base_palette(),
            Some(id) => builtin_theme(id).map(|t| t.palette).ok_or(Issue::Json)?,
        };
        self.palette.validate()?;
        let merged = self.palette.apply_to(base_palette);
        Ok(CustomThemeFile {
            schema_version: self.schema_version,
            id: self.id,
            name: self.name,
            name_ru: self.name_ru,
            author: self.author,
            base: self.mode,
            description: self.description,
            colors: ThemeColors::from_palette(merged),
            density: self.density,
            corner_style: self.corner_style,
            font_scale: self.font_scale,
        })
    }
}

impl CustomThemeFile {
    pub fn display_name(&self, lang: Lang) -> &str {
        match lang {
            Lang::Ru => self
                .name_ru
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&self.name),
            Lang::En => &self.name,
        }
    }

    pub fn preset_key(&self) -> String {
        format!("{CUSTOM_PREFIX}{}", self.id)
    }

    pub fn palette(&self) -> Palette {
        self.colors.apply_to(self.base.base_palette())
    }

    pub fn validate(&self) -> Checked<()> {
        if self.schema_version != 1 || !valid_theme_id(&self.id) {
            return Err(Issue::Json);
        }
        let check_text = |s: &str, max: usize| {
            !s.trim().is_empty()
                && s.chars().count() <= max
                && !s.chars().any(|c| {
                    c.is_control()
                        || crate::validation::is_bidi(c)
                        || crate::validation::is_zero_width(c)
                })
        };
        if !check_text(&self.name, 80) {
            return Err(Issue::Name);
        }
        if let Some(ru) = &self.name_ru
            && !ru.is_empty()
            && !check_text(ru, 80)
        {
            return Err(Issue::Name);
        }
        if let Some(author) = &self.author
            && !author.is_empty()
            && !check_text(author, 80)
        {
            return Err(Issue::Name);
        }
        if let Some(desc) = &self.description
            && !desc.is_empty()
            && !check_text(desc, 256)
        {
            return Err(Issue::Name);
        }
        if let Some(scale) = self.font_scale
            && !(85..=130).contains(&scale)
        {
            return Err(Issue::Json);
        }
        self.colors.validate()
    }

    pub fn from_palette(
        id: String,
        name: String,
        name_ru: Option<String>,
        base: BaseMode,
        palette: Palette,
        prefs: &Preferences,
    ) -> Self {
        Self {
            schema_version: 1,
            id,
            name,
            name_ru,
            author: Some("user".into()),
            base,
            description: None,
            colors: ThemeColors::from_palette(palette),
            density: Some(prefs.density),
            corner_style: Some(prefs.corner_style),
            font_scale: Some(prefs.font_scale.clamp(85, 130)),
        }
    }

    pub fn parse_json(bytes: &[u8]) -> Checked<Self> {
        let value = dto::strict_json(bytes, MAX_THEME_BYTES as usize).map_err(|_| Issue::Json)?;
        let Some(obj) = value.as_object() else {
            return Err(Issue::Json);
        };
        let theme = if obj.contains_key("palette") || obj.contains_key("mode") {
            let mcp: McpThemeFile = serde_json::from_value(value).map_err(|_| Issue::Json)?;
            mcp.into_custom()?
        } else {
            serde_json::from_value(value).map_err(|_| Issue::Json)?
        };
        theme.validate()?;
        Ok(theme)
    }

    pub fn to_json_pretty(&self) -> Checked<String> {
        self.validate()?;
        let data = serde_json::to_string_pretty(self).map_err(|_| Issue::Json)?;
        if data.len() as u64 > MAX_THEME_BYTES {
            return Err(Issue::TooLarge);
        }
        Ok(data)
    }
}

pub struct BuiltinTheme {
    pub id: &'static str,
    pub name_ru: &'static str,
    pub name_en: &'static str,
    pub base: BaseMode,
    pub high_contrast: bool,
    pub palette: Palette,
}

impl BuiltinTheme {
    pub const fn name(&self, lang: Lang) -> &'static str {
        match lang {
            Lang::Ru => self.name_ru,
            Lang::En => self.name_en,
        }
    }
}

pub const BUILTIN_THEMES: [BuiltinTheme; 14] = [
    BuiltinTheme {
        id: "apple-light",
        name_ru: "Светлая Apple",
        name_en: "Apple Light",
        base: BaseMode::Light,
        high_contrast: false,
        palette: Palette::LIGHT,
    },
    BuiltinTheme {
        id: "apple-dark",
        name_ru: "Тёмная Apple",
        name_en: "Apple Dark",
        base: BaseMode::Dark,
        high_contrast: false,
        palette: Palette::DARK,
    },
    BuiltinTheme {
        id: "midnight-oled",
        name_ru: "Полночь OLED",
        name_en: "Midnight OLED",
        base: BaseMode::Dark,
        high_contrast: false,
        palette: Palette {
            canvas: rgb(0x000000),
            rail: rgb(0x0a0c10),
            panel: rgb(0x12151c),
            field: rgb(0x191d26),
            line: rgb(0x252b38),
            outline: rgb(0x364053),
            text: rgb(0xf4f6fa),
            subtle: rgb(0xa3afc2),
            tint: rgb(0x6ec0ff),
            primary: rgb(0x0a5ed7),
            on_primary: rgb(0xfefeff),
            hovered: rgb(0x1f2532),
            pressed: rgb(0x283040),
            selected: rgb(0x142b47),
            positive: rgb(0x52dc96),
            positive_bg: rgb(0x0e3324),
            warning: rgb(0xffc36d),
            error: rgb(0xff828a),
            danger: rgb(0xc42836),
            up: rgb(0x5ee0cf),
            down: rgb(0x74b9ff),
            track: rgb(0x5f6b7d),
            knob: rgb(0xfefefe),
            shadow: Color32::from_black_alpha(120),
        },
    },
    BuiltinTheme {
        id: "graphite",
        name_ru: "Графит",
        name_en: "Graphite",
        base: BaseMode::Dark,
        high_contrast: false,
        palette: Palette {
            canvas: rgb(0x1c1c1c),
            rail: rgb(0x161616),
            panel: rgb(0x262626),
            field: rgb(0x2f2f2f),
            line: rgb(0x3d3d3d),
            outline: rgb(0x505050),
            text: rgb(0xf0f0f0),
            subtle: rgb(0xb3b3b3),
            tint: rgb(0xd0d0d0),
            primary: rgb(0x5b5b5b),
            on_primary: rgb(0xfefeff),
            hovered: rgb(0x353535),
            pressed: rgb(0x404040),
            selected: rgb(0x383838),
            positive: rgb(0x66d495),
            positive_bg: rgb(0x1c3a29),
            warning: rgb(0xf2bd6b),
            error: rgb(0xff8a8a),
            danger: rgb(0xb52f35),
            up: rgb(0x72d1be),
            down: rgb(0xa3c2e0),
            track: rgb(0x6f6f6f),
            knob: rgb(0xfefefe),
            shadow: Color32::from_black_alpha(96),
        },
    },
    BuiltinTheme {
        id: "nord-frost",
        name_ru: "Северный лёд",
        name_en: "Nord Frost",
        base: BaseMode::Dark,
        high_contrast: false,
        palette: Palette {
            canvas: rgb(0x2e3440),
            rail: rgb(0x272c36),
            panel: rgb(0x3b4252),
            field: rgb(0x434c5e),
            line: rgb(0x4c566a),
            outline: rgb(0x5e6980),
            text: rgb(0xeceff4),
            subtle: rgb(0xc4cbd9),
            tint: rgb(0x9bd2e3),
            primary: rgb(0x3b6ea5),
            on_primary: rgb(0xfefeff),
            hovered: rgb(0x475063),
            pressed: rgb(0x505b70),
            selected: rgb(0x30495e),
            positive: rgb(0xa3d99b),
            positive_bg: rgb(0x2c4738),
            warning: rgb(0xf2cb8b),
            error: rgb(0xffb4ba),
            danger: rgb(0xa83b46),
            up: rgb(0x8fbcbb),
            down: rgb(0x88c0d0),
            track: rgb(0x6d788f),
            knob: rgb(0xfefefe),
            shadow: Color32::from_black_alpha(84),
        },
    },
    BuiltinTheme {
        id: "warm-paper",
        name_ru: "Тёплая бумага",
        name_en: "Warm Paper",
        base: BaseMode::Light,
        high_contrast: false,
        palette: Palette {
            canvas: rgb(0xfaf6ee),
            rail: rgb(0xf1eadb),
            panel: rgb(0xf4eee2),
            field: rgb(0xfffdf8),
            line: rgb(0xded4c3),
            outline: rgb(0xc5b8a3),
            text: rgb(0x2c241b),
            subtle: rgb(0x635545),
            tint: rgb(0x7c4a1d),
            primary: rgb(0x8b4f1f),
            on_primary: rgb(0xfffcf8),
            hovered: rgb(0xeae0ce),
            pressed: rgb(0xddd0ba),
            selected: rgb(0xeedcc5),
            positive: rgb(0x1f6b3d),
            positive_bg: rgb(0xddeee0),
            warning: rgb(0x8a4b00),
            error: rgb(0xa32620),
            danger: rgb(0xa82822),
            up: rgb(0x1c6e62),
            down: rgb(0x235a99),
            track: rgb(0x8f8270),
            knob: rgb(0xfffdf8),
            shadow: Color32::from_black_alpha(28),
        },
    },
    BuiltinTheme {
        id: "catppuccin-mocha",
        name_ru: "Мокко",
        name_en: "Mocha",
        base: BaseMode::Dark,
        high_contrast: false,
        palette: Palette {
            canvas: rgb(0x1e1e2e),
            rail: rgb(0x181825),
            panel: rgb(0x313244),
            field: rgb(0x3a3b50),
            line: rgb(0x45475a),
            outline: rgb(0x585b70),
            text: rgb(0xcdd6f4),
            subtle: rgb(0xb4befe),
            tint: rgb(0x9ec5ff),
            primary: rgb(0x3366cc),
            on_primary: rgb(0xfefeff),
            hovered: rgb(0x404258),
            pressed: rgb(0x4c4f69),
            selected: rgb(0x273558),
            positive: rgb(0xa6e3a1),
            positive_bg: rgb(0x213d2e),
            warning: rgb(0xf9e2af),
            error: rgb(0xf599b2),
            danger: rgb(0xb82e52),
            up: rgb(0x94e2d5),
            down: rgb(0x89b4fa),
            track: rgb(0x6c7086),
            knob: rgb(0xf5f7ff),
            shadow: Color32::from_black_alpha(96),
        },
    },
    BuiltinTheme {
        id: "emerald-night",
        name_ru: "Изумрудная ночь",
        name_en: "Emerald Night",
        base: BaseMode::Dark,
        high_contrast: false,
        palette: Palette {
            canvas: rgb(0x0d1916),
            rail: rgb(0x091210),
            panel: rgb(0x142520),
            field: rgb(0x1b302a),
            line: rgb(0x264139),
            outline: rgb(0x36594e),
            text: rgb(0xebf5f1),
            subtle: rgb(0xa6c4b9),
            tint: rgb(0x63e2b7),
            primary: rgb(0x0f7a56),
            on_primary: rgb(0xfefeff),
            hovered: rgb(0x1e362f),
            pressed: rgb(0x27453c),
            selected: rgb(0x12382c),
            positive: rgb(0x6be6a4),
            positive_bg: rgb(0x123f2c),
            warning: rgb(0xffc970),
            error: rgb(0xff8e94),
            danger: rgb(0xb82d39),
            up: rgb(0x66e0d4),
            down: rgb(0x7ac7ff),
            track: rgb(0x527368),
            knob: rgb(0xf8fffc),
            shadow: Color32::from_black_alpha(104),
        },
    },
    BuiltinTheme {
        id: "rose-pine",
        name_ru: "Розовая сосна",
        name_en: "Rosé Pine",
        base: BaseMode::Dark,
        high_contrast: false,
        palette: Palette {
            canvas: rgb(0x191724),
            rail: rgb(0x13111c),
            panel: rgb(0x1f1d2e),
            field: rgb(0x28263b),
            line: rgb(0x37334e),
            outline: rgb(0x4b4668),
            text: rgb(0xe8e4f3),
            subtle: rgb(0xb4aed1),
            tint: rgb(0xd0b8f0),
            primary: rgb(0x7a4ea8),
            on_primary: rgb(0xfefeff),
            hovered: rgb(0x2e2b42),
            pressed: rgb(0x383451),
            selected: rgb(0x33274d),
            positive: rgb(0x9bd6db),
            positive_bg: rgb(0x1d3b42),
            warning: rgb(0xf6c177),
            error: rgb(0xf08fa8),
            danger: rgb(0xb52b51),
            up: rgb(0x9ccfd8),
            down: rgb(0xc4a7e7),
            track: rgb(0x6d678a),
            knob: rgb(0xfaf8ff),
            shadow: Color32::from_black_alpha(104),
        },
    },
    BuiltinTheme {
        id: "solarized-light",
        name_ru: "Солярис (светлая)",
        name_en: "Solarized Light",
        base: BaseMode::Light,
        high_contrast: false,
        palette: Palette {
            canvas: rgb(0xfdf6e3),
            rail: rgb(0xeee8d5),
            panel: rgb(0xf4eedc),
            field: rgb(0xfffbf0),
            line: rgb(0xdad2be),
            outline: rgb(0xc4baa2),
            text: rgb(0x1d2b30),
            subtle: rgb(0x4f6166),
            tint: rgb(0x195e91),
            primary: rgb(0x1b6399),
            on_primary: rgb(0xfffdf7),
            hovered: rgb(0xe6dec9),
            pressed: rgb(0xd9cfb6),
            selected: rgb(0xd7e4ea),
            positive: rgb(0x3d6600),
            positive_bg: rgb(0xe1ecc9),
            warning: rgb(0x825700),
            error: rgb(0xb02120),
            danger: rgb(0xb52524),
            up: rgb(0x176b63),
            down: rgb(0x1b6399),
            track: rgb(0x7d8c8f),
            knob: rgb(0xfffdf7),
            shadow: Color32::from_black_alpha(28),
        },
    },
    BuiltinTheme {
        id: "high-contrast-light",
        name_ru: "Высокий контраст (светлая)",
        name_en: "High Contrast Light",
        base: BaseMode::Light,
        high_contrast: true,
        palette: Palette {
            canvas: rgb(0xffffff),
            rail: rgb(0xf2f4f7),
            panel: rgb(0xf4f6f9),
            field: rgb(0xffffff),
            line: rgb(0x6b7280),
            outline: rgb(0x374151),
            text: rgb(0x000000),
            subtle: rgb(0x1f2937),
            tint: rgb(0x003d99),
            primary: rgb(0x003d99),
            on_primary: rgb(0xffffff),
            hovered: rgb(0xe5e7eb),
            pressed: rgb(0xd1d5db),
            selected: rgb(0xdbeafe),
            positive: rgb(0x0a4f2d),
            positive_bg: rgb(0xdcfce7),
            warning: rgb(0x6e3600),
            error: rgb(0x8f0d16),
            danger: rgb(0x8f0d16),
            up: rgb(0x064e46),
            down: rgb(0x003d99),
            track: rgb(0x4b5563),
            knob: rgb(0xffffff),
            shadow: Color32::from_black_alpha(48),
        },
    },
    BuiltinTheme {
        id: "high-contrast-dark",
        name_ru: "Высокий контраст (тёмная)",
        name_en: "High Contrast Dark",
        base: BaseMode::Dark,
        high_contrast: true,
        palette: Palette {
            canvas: rgb(0x000000),
            rail: rgb(0x0a0a0c),
            panel: rgb(0x121216),
            field: rgb(0x16161c),
            line: rgb(0x71717a),
            outline: rgb(0xa1a1aa),
            text: rgb(0xffffff),
            subtle: rgb(0xe4e4e7),
            tint: rgb(0x93d5ff),
            primary: rgb(0x0047ab),
            on_primary: rgb(0xffffff),
            hovered: rgb(0x27272e),
            pressed: rgb(0x353540),
            selected: rgb(0x0c2d57),
            positive: rgb(0x7ef7b4),
            positive_bg: rgb(0x082e1b),
            warning: rgb(0xffdb78),
            error: rgb(0xff9ea4),
            danger: rgb(0x9e1120),
            up: rgb(0x7ff5e8),
            down: rgb(0x93d5ff),
            track: rgb(0x8a8a96),
            knob: rgb(0xffffff),
            shadow: Color32::from_black_alpha(140),
        },
    },
    BuiltinTheme {
        id: "obsidian-mono",
        name_ru: "Обсидиан",
        name_en: "Obsidian",
        base: BaseMode::Dark,
        high_contrast: false,
        palette: Palette {
            canvas: rgb(0x000000),
            rail: rgb(0x080808),
            panel: rgb(0x111113),
            field: rgb(0x18181b),
            line: rgb(0x242428),
            outline: rgb(0x36363c),
            text: rgb(0xf4f4f5),
            subtle: rgb(0x9898a0),
            tint: rgb(0xd4d4d8),
            primary: rgb(0xf2f2f3),
            on_primary: rgb(0x09090b),
            hovered: rgb(0x1c1c20),
            pressed: rgb(0x26262b),
            selected: rgb(0x232328),
            positive: rgb(0x6ee7b7),
            positive_bg: rgb(0x10281f),
            warning: rgb(0xf3c97c),
            error: rgb(0xf59b9e),
            danger: rgb(0xb92c38),
            up: rgb(0xd4d4d8),
            down: rgb(0xa1a1aa),
            track: rgb(0x52525b),
            knob: rgb(0xf4f4f5),
            shadow: Color32::from_black_alpha(112),
        },
    },
    BuiltinTheme {
        id: "alabaster-mono",
        name_ru: "Алебастр",
        name_en: "Alabaster",
        base: BaseMode::Light,
        high_contrast: false,
        palette: Palette {
            canvas: rgb(0xffffff),
            rail: rgb(0xf4f4f5),
            panel: rgb(0xf7f7f8),
            field: rgb(0xffffff),
            line: rgb(0xe4e4e7),
            outline: rgb(0xc8c8cf),
            text: rgb(0x141416),
            subtle: rgb(0x5c5c66),
            tint: rgb(0x27272a),
            primary: rgb(0x18181b),
            on_primary: rgb(0xfafafa),
            hovered: rgb(0xececef),
            pressed: rgb(0xe0e0e5),
            selected: rgb(0xe8e8ec),
            positive: rgb(0x116e43),
            positive_bg: rgb(0xe2f3ea),
            warning: rgb(0x8f5106),
            error: rgb(0xad252d),
            danger: rgb(0xb4232c),
            up: rgb(0x3f3f46),
            down: rgb(0x18181b),
            track: rgb(0x71717a),
            knob: rgb(0xffffff),
            shadow: Color32::from_black_alpha(28),
        },
    },
];

pub const ACCENT_SWATCHES: [(&str, &str, &str); 9] = [
    ("#1466ce", "Синий", "Blue"),
    ("#4f46e5", "Индиго", "Indigo"),
    ("#7c3aed", "Фиолетовый", "Purple"),
    ("#be185d", "Розовый", "Pink"),
    ("#b91c1c", "Алый", "Crimson"),
    ("#c2410c", "Янтарный", "Amber"),
    ("#047857", "Изумрудный", "Emerald"),
    ("#0f766e", "Бирюзовый", "Teal"),
    ("#475569", "Сланец", "Slate"),
];

pub fn builtin_theme(id: &str) -> Option<&'static BuiltinTheme> {
    BUILTIN_THEMES.iter().find(|t| t.id == id)
}

pub fn valid_theme_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 48 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return false;
    }
    !crate::validation::is_windows_reserved_name(id)
}

pub fn valid_preset(preset: &str) -> bool {
    if preset == SYSTEM_PRESET || builtin_theme(preset).is_some() {
        return true;
    }
    preset
        .strip_prefix(CUSTOM_PREFIX)
        .is_some_and(valid_theme_id)
}

pub fn normalize_cli_theme(raw: &str) -> Option<String> {
    match raw {
        "system" => Some(SYSTEM_PRESET.into()),
        "light" => Some("apple-light".into()),
        "dark" => Some("apple-dark".into()),
        other if valid_preset(other) => Some(other.into()),
        _ => None,
    }
}

pub fn parse_hex_color(s: &str) -> Option<Color32> {
    let bytes = s.as_bytes();
    if bytes.len() != 7 || bytes[0] != b'#' || !bytes[1..].iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let hex = |range: std::ops::Range<usize>| u8::from_str_radix(&s[range], 16).ok();
    Some(Color32::from_rgb(hex(1..3)?, hex(3..5)?, hex(5..7)?))
}

pub fn format_hex_color(c: Color32) -> String {
    format!("#{:02x}{:02x}{:02x}", c.r(), c.g(), c.b())
}

pub fn luminance(c: Color32) -> f64 {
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

pub fn contrast(a: Color32, b: Color32) -> f64 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

pub fn best_on_color(bg: Color32) -> Color32 {
    let white = rgb(0xfefeff);
    let dark = rgb(0x0d1117);
    if contrast(white, bg) >= contrast(dark, bg) {
        white
    } else {
        dark
    }
}

fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let ch = |x: u8, y: u8| ((x as f32) * (1.0 - t) + (y as f32) * t).round() as u8;
    Color32::from_rgb(ch(a.r(), b.r()), ch(a.g(), b.g()), ch(a.b(), b.b()))
}

pub fn derive_accent(p: &mut Palette, accent: Color32, is_dark: bool) {
    p.primary = accent;
    p.on_primary = best_on_color(accent);
    p.selected = mix(p.panel, accent, if is_dark { 0.22 } else { 0.14 });
    let target = if is_dark {
        rgb(0xfefeff)
    } else {
        rgb(0x0d1117)
    };
    let mut tint = accent;
    for step in 0..=20 {
        let candidate = mix(accent, target, step as f32 / 20.0);
        let ok = [p.canvas, p.rail, p.panel, p.field, p.selected]
            .into_iter()
            .all(|bg| contrast(candidate, bg) >= 4.5);
        tint = candidate;
        if ok {
            break;
        }
    }
    p.tint = tint;
}

pub fn min_text_contrast(p: &Palette) -> f64 {
    let mut min_ratio = f64::INFINITY;
    for bg in [p.canvas, p.rail, p.panel, p.field] {
        for fg in [p.text, p.subtle, p.tint, p.positive, p.error, p.warning] {
            min_ratio = min_ratio.min(contrast(fg, bg));
        }
    }
    min_ratio = min_ratio.min(contrast(p.on_primary, p.primary));
    min_ratio = min_ratio.min(contrast(best_on_color(p.danger), p.danger));
    min_ratio = min_ratio.min(contrast(p.tint, p.selected));
    min_ratio.min(contrast(p.positive, p.positive_bg))
}

pub fn resolve_theme_pair(
    prefs: &Preferences,
    custom_themes: &[CustomThemeFile],
) -> (Palette, Palette, Option<bool>) {
    let (mut light, mut dark, forced_dark) = if prefs.theme_preset == SYSTEM_PRESET {
        (Palette::LIGHT, Palette::DARK, None)
    } else if let Some(builtin) = builtin_theme(&prefs.theme_preset) {
        (
            builtin.palette,
            builtin.palette,
            Some(builtin.base.is_dark()),
        )
    } else if let Some(id) = prefs.theme_preset.strip_prefix(CUSTOM_PREFIX)
        && let Some(custom) = custom_themes.iter().find(|t| t.id == id)
    {
        let p = custom.palette();
        (p, p, Some(custom.base.is_dark()))
    } else {
        match prefs.theme {
            Appearance::Light => (Palette::LIGHT, Palette::LIGHT, Some(false)),
            Appearance::Dark => (Palette::DARK, Palette::DARK, Some(true)),
            Appearance::System => (Palette::LIGHT, Palette::DARK, None),
        }
    };
    if let Some(accent) = prefs.accent_override.as_deref().and_then(parse_hex_color) {
        derive_accent(&mut light, accent, forced_dark.unwrap_or(false));
        derive_accent(&mut dark, accent, forced_dark.unwrap_or(true));
    }
    (light, dark, forced_dark)
}

pub fn sync_appearance_base(prefs: &mut Preferences, custom_themes: &[CustomThemeFile]) {
    prefs.theme = if prefs.theme_preset == SYSTEM_PRESET {
        Appearance::System
    } else if let Some(b) = builtin_theme(&prefs.theme_preset) {
        b.base.appearance()
    } else if let Some(id) = prefs.theme_preset.strip_prefix(CUSTOM_PREFIX)
        && let Some(c) = custom_themes.iter().find(|t| t.id == id)
    {
        c.base.appearance()
    } else {
        prefs.theme
    };
}

/// Active theme metrics cached inside `egui::Context::data`.
#[derive(Clone, Copy, Debug)]
pub struct ThemeRuntime {
    pub light: Palette,
    pub dark: Palette,
    pub forced_dark: Option<bool>,
    pub scale: f32,
    pub radius: u8,
    pub group_radius: u8,
    pub dialog_radius: u8,
    pub row: f32,
    pub dense: f32,
    pub control: f32,
    pub outer: i8,
    pub compact_outer: i8,
    pub item_gap: [f32; 2],
    pub body_size: f32,
    pub caption_size: f32,
    pub label_size: f32,
    pub section_size: f32,
    pub title_size: f32,
}

impl Default for ThemeRuntime {
    fn default() -> Self {
        Self::from_parts(
            Palette::LIGHT,
            Palette::DARK,
            None,
            Density::Standard,
            CornerStyle::Apple,
            100,
        )
    }
}

impl ThemeRuntime {
    pub fn from_parts(
        light: Palette,
        dark: Palette,
        forced_dark: Option<bool>,
        density: Density,
        corners: CornerStyle,
        font_scale: u16,
    ) -> Self {
        let scale = font_scale.clamp(85, 130) as f32 / 100.0;
        let (radius, group_radius, dialog_radius) = corners.radii();
        let (row_base, dense_base, control_base, outer_base, compact_outer_base, gap_x, gap_y) =
            match density {
                Density::Compact => (44.0, 30.0, 28.0, 22.0, 14.0, 6.0, 4.0),
                Density::Standard => (
                    layout::ROW,
                    layout::DENSE,
                    layout::CONTROL,
                    layout::OUTER as f32,
                    layout::COMPACT_OUTER as f32,
                    8.0,
                    6.0,
                ),
                Density::Comfortable => (58.0, 38.0, 36.0, 36.0, 24.0, 10.0, 8.0),
            };
        Self {
            light,
            dark,
            forced_dark,
            scale,
            radius,
            group_radius,
            dialog_radius,
            row: (row_base * scale.max(0.92)).round(),
            dense: (dense_base * scale.max(0.92)).round(),
            control: (control_base * scale.max(0.92)).round(),
            outer: outer_base.round().clamp(12.0, 48.0) as i8,
            compact_outer: compact_outer_base.round().clamp(10.0, 36.0) as i8,
            item_gap: [gap_x, gap_y],
            body_size: size::BODY * scale,
            caption_size: size::CAPTION * scale,
            label_size: size::LABEL * scale,
            section_size: size::SECTION * scale,
            title_size: size::TITLE * scale,
        }
    }

    pub fn id() -> egui::Id {
        egui::Id::new("throne_theme_runtime")
    }

    pub fn get(ctx: &egui::Context) -> Self {
        ctx.data(|d| d.get_temp::<Self>(Self::id()).unwrap_or_default())
    }

    pub fn active_palette(self, dark_mode: bool) -> Palette {
        match self.forced_dark {
            Some(true) => self.dark,
            Some(false) => self.light,
            None if dark_mode => self.dark,
            None => self.light,
        }
    }
}

pub fn load_custom_themes(themes_dir: Option<&Path>) -> Vec<CustomThemeFile> {
    let Some(dir) = themes_dir else {
        return Vec::new();
    };
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return Vec::new();
    };
    if is_reparse(&dir_meta) || !dir_meta.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        })
        .collect();
    paths.sort();
    let mut themes = Vec::new();
    for path in paths.into_iter().take(MAX_CUSTOM_THEMES) {
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !valid_theme_id(stem) {
            continue;
        }
        let Ok(theme) = read_custom_theme_file(&path, stem) else {
            continue;
        };
        themes.push(theme);
    }
    themes
}

fn read_custom_theme_file(path: &Path, expected_id: &str) -> Checked<CustomThemeFile> {
    let pre = fs::symlink_metadata(path).map_err(|_| Issue::File)?;
    if is_reparse(&pre) || !pre.is_file() || pre.len() > MAX_THEME_BYTES {
        return Err(Issue::File);
    }
    let file = open_regular_nofollow(path).map_err(|_| Issue::File)?;
    let meta = file.metadata().map_err(|_| Issue::File)?;
    if is_reparse(&meta) || !meta.is_file() || meta.len() > MAX_THEME_BYTES {
        return Err(Issue::File);
    }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_THEME_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Issue::File)?;
    if raw.len() as u64 > MAX_THEME_BYTES {
        return Err(Issue::TooLarge);
    }
    let theme = CustomThemeFile::parse_json(&raw)?;
    if theme.id != expected_id {
        return Err(Issue::Json);
    }
    Ok(theme)
}

pub fn save_custom_theme(dir: &Path, theme: &CustomThemeFile) -> Checked<PathBuf> {
    theme.validate()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir).map_err(|_| Issue::Storage)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir).map_err(|_| Issue::Storage)?;
    let meta = fs::symlink_metadata(dir).map_err(|_| Issue::Storage)?;
    if is_reparse(&meta) || !meta.is_dir() {
        return Err(Issue::Storage);
    }
    let target = dir.join(format!("{}.json", theme.id));
    let json = theme.to_json_pretty()?;
    atomic_write(&target, json.as_bytes()).map_err(|_| Issue::Storage)?;
    Ok(target)
}

pub fn delete_custom_theme(dir: &Path, id: &str) -> Checked<()> {
    if !valid_theme_id(id) {
        return Err(Issue::Json);
    }
    let target = dir.join(format!("{id}.json"));
    let meta = fs::symlink_metadata(&target).map_err(|_| Issue::Missing)?;
    if is_reparse(&meta) || !meta.is_file() {
        return Err(Issue::File);
    }
    fs::remove_file(&target).map_err(|_| Issue::Storage)
}

/// Generates a unique valid theme ID in `custom_themes` (e.g. `my-theme`, `my-theme-2`).
pub fn next_custom_id(base: &str, existing: &[CustomThemeFile]) -> String {
    let mut stem: String = base
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    stem = stem.trim_matches(|c| c == '-' || c == '_').to_owned();
    if stem.is_empty() {
        stem = "custom-theme".into();
    }
    if stem.len() > 40 {
        stem.truncate(40);
    }
    if !existing.iter().any(|t| t.id == stem) && valid_theme_id(&stem) {
        return stem;
    }
    for n in 2..=999 {
        let candidate = format!("{stem}-{n}");
        if valid_theme_id(&candidate) && !existing.iter().any(|t| t.id == candidate) {
            return candidate;
        }
    }
    "custom-theme".into()
}

/// Stamp-based external watcher for `ui.json` and `themes/`.
/// Only polled while the window is visible — zero wakes and zero CPU in tray.
pub struct ThemeWatcher {
    prefs_stamp: Option<(Option<SystemTime>, u64)>,
    themes_stamp: Vec<(String, Option<SystemTime>, u64)>,
    last_check: Instant,
    was_focused: bool,
}

impl Default for ThemeWatcher {
    fn default() -> Self {
        Self {
            prefs_stamp: None,
            themes_stamp: Vec::new(),
            last_check: Instant::now(),
            was_focused: false,
        }
    }
}

#[derive(Default)]
pub struct WatchUpdate {
    pub prefs_changed: bool,
    pub themes_changed: bool,
}

fn file_stamp(path: &Path) -> Option<(Option<SystemTime>, u64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if is_reparse(&meta) || !meta.is_file() {
        return None;
    }
    Some((meta.modified().ok(), meta.len()))
}

fn dir_stamp(dir: &Path) -> Vec<(String, Option<SystemTime>, u64)> {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return Vec::new();
    };
    if is_reparse(&dir_meta) || !dir_meta.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten().take(MAX_CUSTOM_THEMES * 2) {
        let path = entry.path();
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some((mtime, len)) = file_stamp(&path) {
            out.push((name, mtime, len));
        }
    }
    out.sort();
    out
}

impl ThemeWatcher {
    pub fn seed(&mut self, prefs_path: Option<&Path>, themes_dir: Option<&Path>) {
        self.prefs_stamp = prefs_path.and_then(file_stamp);
        self.themes_stamp = themes_dir.map(dir_stamp).unwrap_or_default();
        self.last_check = Instant::now();
    }

    pub fn record_prefs_saved(&mut self, prefs_path: &Path) {
        self.prefs_stamp = file_stamp(prefs_path);
    }

    pub fn record_themes_saved(&mut self, themes_dir: &Path) {
        self.themes_stamp = dir_stamp(themes_dir);
    }

    pub fn poll(
        &mut self,
        ctx: &egui::Context,
        prefs_path: Option<&Path>,
        themes_dir: Option<&Path>,
    ) -> WatchUpdate {
        if prefs_path.is_none() && themes_dir.is_none() {
            return WatchUpdate::default();
        }
        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(false));
        let gained_focus = focused && !self.was_focused;
        self.was_focused = focused;

        let now = Instant::now();
        let interval = Duration::from_secs(1);
        let elapsed = now.saturating_duration_since(self.last_check);
        if !gained_focus && elapsed < interval {
            ctx.request_repaint_after(interval - elapsed);
            return WatchUpdate::default();
        }
        self.last_check = now;
        ctx.request_repaint_after(interval);

        let mut update = WatchUpdate::default();
        if let Some(path) = prefs_path {
            let stamp = file_stamp(path);
            if stamp != self.prefs_stamp {
                self.prefs_stamp = stamp;
                update.prefs_changed = true;
            }
        }
        if let Some(dir) = themes_dir {
            let stamp = dir_stamp(dir);
            if stamp != self.themes_stamp {
                self.themes_stamp = stamp;
                update.themes_changed = true;
            }
        }
        update
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_fourteen_builtin_themes_pass_wcag_aa_and_hc_pass_aaa() {
        assert_eq!(BUILTIN_THEMES.len(), 14);
        let mut ids = std::collections::BTreeSet::new();
        let mut failures = Vec::new();
        for theme in &BUILTIN_THEMES {
            assert!(valid_theme_id(theme.id), "invalid id: {}", theme.id);
            assert!(ids.insert(theme.id), "duplicate id: {}", theme.id);
            assert_ne!(theme.name_ru, theme.name_en);
            let p = theme.palette;
            let threshold = if theme.high_contrast { 7.0 } else { 4.5 };
            for (bg_name, bg) in [
                ("canvas", p.canvas),
                ("rail", p.rail),
                ("panel", p.panel),
                ("field", p.field),
            ] {
                for (fg_name, fg) in [
                    ("text", p.text),
                    ("subtle", p.subtle),
                    ("tint", p.tint),
                    ("positive", p.positive),
                    ("error", p.error),
                    ("warning", p.warning),
                ] {
                    let ratio = contrast(fg, bg);
                    if ratio < threshold {
                        failures.push(format!(
                            "{}: {fg_name} over {bg_name} = {ratio:.2} < {threshold}",
                            theme.id
                        ));
                    }
                }
            }
            let primary_ratio = contrast(p.on_primary, p.primary);
            if primary_ratio < threshold {
                failures.push(format!(
                    "{}: on_primary over primary = {primary_ratio:.2} < {threshold}",
                    theme.id
                ));
            }
            let danger_fg = best_on_color(p.danger);
            let danger_ratio = contrast(danger_fg, p.danger);
            if danger_ratio < threshold {
                failures.push(format!(
                    "{}: best_on_color(danger) over danger = {danger_ratio:.2} < {threshold}",
                    theme.id
                ));
            }
            let sel = contrast(p.tint, p.selected);
            if sel < threshold {
                failures.push(format!(
                    "{}: tint over selected = {sel:.2} < {threshold}",
                    theme.id
                ));
            }
            let pos = contrast(p.positive, p.positive_bg);
            if pos < threshold {
                failures.push(format!(
                    "{}: positive over positive_bg = {pos:.2} < {threshold}",
                    theme.id
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "WCAG failures:\n{}",
            failures.join("\n")
        );
    }

    #[test]
    fn accent_override_preserves_legible_contrast_for_extreme_colors() {
        for base in [Palette::LIGHT, Palette::DARK] {
            let is_dark = base.canvas == Palette::DARK.canvas;
            for hex in ["#000000", "#ffffff", "#ffff00", "#ff00ff", "#1466ce"] {
                let mut p = base;
                derive_accent(&mut p, parse_hex_color(hex).unwrap(), is_dark);
                assert!(
                    contrast(p.on_primary, p.primary) >= 4.5,
                    "on_primary contrast failed for {hex} (dark={is_dark})"
                );
                for bg in [p.canvas, p.rail, p.panel, p.field, p.selected] {
                    assert!(
                        contrast(p.tint, bg) >= 4.5,
                        "tint contrast failed for {hex} over {bg:?} (dark={is_dark})"
                    );
                }
            }
        }
    }

    #[test]
    fn custom_theme_validation_round_trip_and_limits() {
        let dir = tempfile::tempdir().unwrap();
        let prefs = Preferences {
            density: Density::Compact,
            corner_style: CornerStyle::Soft,
            font_scale: 110,
            ..Default::default()
        };
        let theme = CustomThemeFile::from_palette(
            "ocean-breeze".into(),
            "Ocean Breeze".into(),
            Some("Океанский бриз".into()),
            BaseMode::Dark,
            Palette::DARK,
            &prefs,
        );
        let path = save_custom_theme(dir.path(), &theme).unwrap();
        assert!(path.is_file());
        let loaded = load_custom_themes(Some(dir.path()));
        assert_eq!(loaded, vec![theme.clone()]);

        // Invalid IDs / bad hex / unknown field / oversized file must be skipped safely.
        assert!(!valid_theme_id("../escape"));
        assert!(!valid_theme_id("UpperCase"));
        assert!(!valid_theme_id("CON"));
        assert!(!valid_theme_id("a".repeat(49).as_str()));
        fs::write(
            dir.path().join("bad-hex.json"),
            r##"{"schema_version":1,"id":"bad-hex","name":"Bad","base":"dark","colors":{"canvas":"#xyz123"}}"##,
        )
        .unwrap();
        fs::write(
            dir.path().join("unknown-field.json"),
            r#"{"schema_version":1,"id":"unknown-field","name":"Bad","base":"dark","evil":true}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("wrong-id.json"),
            r#"{"schema_version":1,"id":"other-id","name":"Bad","base":"dark"}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("huge.json"),
            vec![b' '; MAX_THEME_BYTES as usize + 1],
        )
        .unwrap();
        let loaded = load_custom_themes(Some(dir.path()));
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "ocean-breeze");

        delete_custom_theme(dir.path(), "ocean-breeze").unwrap();
        assert!(load_custom_themes(Some(dir.path())).is_empty());
    }

    #[test]
    fn watcher_detects_external_theme_and_prefs_changes() {
        let dir = tempfile::tempdir().unwrap();
        let prefs = dir.path().join("ui.json");
        let themes = dir.path().join("themes");
        fs::create_dir_all(&themes).unwrap();
        fs::write(&prefs, r#"{"theme":"light"}"#).unwrap();
        let mut watcher = ThemeWatcher::default();
        watcher.seed(Some(&prefs), Some(&themes));
        let ctx = egui::Context::default();
        watcher.last_check = Instant::now() - Duration::from_secs(2);
        let u = watcher.poll(&ctx, Some(&prefs), Some(&themes));
        assert!(!u.prefs_changed && !u.themes_changed);

        fs::write(&prefs, r#"{"theme":"dark","theme_preset":"midnight-oled"}"#).unwrap();
        fs::write(
            themes.join("agent-night.json"),
            r#"{"schema_version":1,"id":"agent-night","name":"Agent Night","base":"dark"}"#,
        )
        .unwrap();
        watcher.last_check = Instant::now() - Duration::from_secs(2);
        let u = watcher.poll(&ctx, Some(&prefs), Some(&themes));
        assert!(u.prefs_changed && u.themes_changed);
    }

    #[test]
    fn parses_mcp_theme_definition_schema_strictly() {
        let valid = br##"{
            "schema_version": 1,
            "id": "mcp-obsidian-custom",
            "name": "MCP Obsidian Custom",
            "description": "Created by MCP",
            "author": "agent",
            "mode": "dark",
            "base": "obsidian-mono",
            "palette": {
                "canvas": "#000000",
                "primary": "#f2f2f3",
                "on_primary": "#09090b"
            }
        }"##;
        let parsed = CustomThemeFile::parse_json(valid).unwrap();
        assert_eq!(parsed.id, "mcp-obsidian-custom");
        assert_eq!(parsed.base, BaseMode::Dark);
        let p = parsed.palette();
        assert_eq!(p.canvas, rgb(0x000000));
        assert_eq!(p.primary, rgb(0xf2f2f3));
        assert_eq!(p.on_primary, rgb(0x09090b));
        assert_eq!(p.panel, rgb(0x111113));

        let unknown = br##"{
            "schema_version": 1,
            "id": "bad",
            "name": "Bad",
            "mode": "dark",
            "palette": {},
            "extra": true
        }"##;
        assert!(CustomThemeFile::parse_json(unknown).is_err());

        let bad_base = br##"{
            "schema_version": 1,
            "id": "bad-base",
            "name": "Bad Base",
            "mode": "dark",
            "base": "nonexistent-preset",
            "palette": {}
        }"##;
        assert!(CustomThemeFile::parse_json(bad_base).is_err());
    }
}
