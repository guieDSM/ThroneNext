//! Built-in 14-theme catalog, custom `<ui_dir>/themes/<id>.json` storage
//! (100% compatible with `rust-ui/src/design/themes.rs` schema v1),
//! `ui.json` preferences management, and WCAG 2.1 contrast auditing.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    env,
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use throne_model::{Error, Result, host_path, strict_json};

pub const THEME_SCHEMA_VERSION: u32 = 1;
pub const MAX_THEME_BYTES: usize = 32 * 1024;
pub const MAX_PREFS_BYTES: usize = 512 * 1024;
pub const MAX_CUSTOM_THEMES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Density {
    Compact,
    Standard,
    Comfortable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CornerStyle {
    Sharp,
    Apple,
    Soft,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemePalette {
    pub canvas: String,
    pub rail: String,
    pub panel: String,
    pub field: String,
    pub line: String,
    pub outline: String,
    pub text: String,
    pub subtle: String,
    pub tint: String,
    pub primary: String,
    pub on_primary: String,
    pub hovered: String,
    pub pressed: String,
    pub selected: String,
    pub positive: String,
    pub positive_bg: String,
    pub warning: String,
    pub error: String,
    pub danger: String,
    pub up: String,
    pub down: String,
    pub track: String,
    pub knob: String,
    pub shadow_alpha: u8,
}

/// Partial color overlay matching `rust-ui::design::themes::ThemeColors`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PartialPalette {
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

/// Theme file representation matching `rust-ui/src/design/themes.rs` `CustomThemeFile` (schema v1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemeDefinition {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_ru: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    pub base: ThemeMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub colors: ThemePalette,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub density: Option<Density>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corner_style: Option<CornerStyle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub font_scale: Option<u16>,
}

/// Wire parser for `<ui_dir>/themes/<id>.json` supporting omitted/partial `colors`
/// (filled from `base` built-in palette identically to `rust-ui::design::themes::CustomThemeFile`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCustomThemeFile {
    schema_version: u32,
    id: String,
    name: String,
    #[serde(default)]
    name_ru: Option<String>,
    #[serde(default)]
    author: Option<String>,
    base: ThemeMode,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    colors: PartialPalette,
    #[serde(default)]
    density: Option<Density>,
    #[serde(default)]
    corner_style: Option<CornerStyle>,
    #[serde(default)]
    font_scale: Option<u16>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ContrastCheck {
    pub pair: String,
    pub fg: String,
    pub bg: String,
    pub ratio: f64,
    pub aa_pass: bool,
    pub aaa_pass: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ContrastReport {
    pub aa_passed: bool,
    pub aaa_passed: bool,
    pub min_ratio: f64,
    pub warnings: Vec<String>,
    pub checks: Vec<ContrastCheck>,
}

struct BuiltinSpec {
    id: &'static str,
    name: &'static str,
    name_ru: &'static str,
    description: &'static str,
    base: ThemeMode,
    colors: [&'static str; 23],
    shadow_alpha: u8,
}

const BUILTINS: &[BuiltinSpec] = &[
    BuiltinSpec {
        id: "apple-light",
        name: "Apple Light",
        name_ru: "Светлая Apple",
        description: "Clean macOS-inspired light surface with high-clarity blue accents.",
        base: ThemeMode::Light,
        colors: [
            "#fcfcfd", "#eff2f6", "#f3f5f8", "#fefefe", "#dde1e7", "#c7cdd6", "#191d24", "#596371",
            "#135bbb", "#1466ce", "#fefeff", "#e6ebf1", "#d7e0eb", "#dceafa", "#107345", "#def3e7",
            "#945204", "#b2272f", "#b92530", "#0a796d", "#1764ca", "#808996", "#fefefe",
        ],
        shadow_alpha: 32,
    },
    BuiltinSpec {
        id: "apple-dark",
        name: "Apple Dark",
        name_ru: "Тёмная Apple",
        description: "Balanced dark slate workspace matching native desktop dark mode.",
        base: ThemeMode::Dark,
        colors: [
            "#1b1d21", "#15171b", "#24272d", "#2c3036", "#373b43", "#474d58", "#f1f3f6", "#b0b8c4",
            "#88bcff", "#246ccc", "#fefeff", "#30353d", "#3a414c", "#213e62", "#62d8a0", "#173f32",
            "#ffc174", "#ff8e92", "#b92c38", "#67d2c0", "#80b8ff", "#727b89", "#fefefe",
        ],
        shadow_alpha: 88,
    },
    BuiltinSpec {
        id: "midnight-oled",
        name: "Midnight OLED",
        name_ru: "Полночь OLED",
        description: "Pure black OLED canvas with deep navy cards and crisp blue accents.",
        base: ThemeMode::Dark,
        colors: [
            "#000000", "#07090d", "#10131a", "#181d27", "#262c38", "#3a4354", "#f4f7fb", "#a8b3c7",
            "#7cc0ff", "#1f6feb", "#ffffff", "#1d2432", "#273144", "#163357", "#5ce0a8", "#0e3528",
            "#ffc56d", "#ff8a93", "#c42b38", "#5ad8c8", "#7ab8ff", "#647084", "#ffffff",
        ],
        shadow_alpha: 120,
    },
    BuiltinSpec {
        id: "graphite",
        name: "Graphite",
        name_ru: "Графит",
        description: "Neutral monochrome charcoal surfaces with restrained cool steel accents.",
        base: ThemeMode::Dark,
        colors: [
            "#1c1c1e", "#161618", "#252528", "#2e2e32", "#3a3a3f", "#4e4e55", "#f2f2f7", "#b4b4bc",
            "#9bb8e8", "#4d5a70", "#ffffff", "#34343a", "#404047", "#2c3749", "#6cd9a5", "#1c3c2f",
            "#f5c16c", "#ff9094", "#b82d38", "#6cd0c2", "#90b8f0", "#787882", "#fefefe",
        ],
        shadow_alpha: 92,
    },
    BuiltinSpec {
        id: "nord-frost",
        name: "Nord Frost",
        name_ru: "Северный лёд",
        description: "Arctic polar-night surfaces paired with crisp frost cyan highlights.",
        base: ThemeMode::Dark,
        colors: [
            "#222732", "#1b2029", "#2a303e", "#313847", "#3e475a", "#505b72", "#eceff4", "#b8c3d4",
            "#88c0d0", "#3a6c8e", "#ffffff", "#374052", "#424d63", "#264154", "#8fd49c", "#1e3b2e",
            "#f0ca7d", "#f2939c", "#b93a47", "#88d0c4", "#8fbcdd", "#77849c", "#eceff4",
        ],
        shadow_alpha: 96,
    },
    BuiltinSpec {
        id: "warm-paper",
        name: "Warm Paper",
        name_ru: "Тёплая бумага",
        description: "Soft warm parchment light theme easy on the eyes for long sessions.",
        base: ThemeMode::Light,
        colors: [
            "#faf7f2", "#f0ebe1", "#f4efe6", "#fffdf9", "#ded6c8", "#c7bca9", "#231f1b", "#5f564b",
            "#1b599e", "#1e60a8", "#fffdf9", "#e9e2d5", "#ddd4c3", "#dde7f2", "#166d42", "#dfeee3",
            "#8d4e08", "#ad282d", "#b4282e", "#147266", "#1d5ea8", "#84796a", "#fffdf9",
        ],
        shadow_alpha: 28,
    },
    BuiltinSpec {
        id: "catppuccin-mocha",
        name: "Catppuccin Mocha",
        name_ru: "Мокко",
        description: "Soothing pastel dark theme tuned for strict WCAG AA readability.",
        base: ThemeMode::Dark,
        colors: [
            "#1e1e2e", "#181825", "#27273a", "#313244", "#41435a", "#545773", "#cdd6f4", "#b4bdd9",
            "#89b4fa", "#3b5fc2", "#ffffff", "#383a50", "#45475a", "#27395c", "#a6e3a1", "#1f3d2d",
            "#f9e2af", "#f38ba8", "#ba3253", "#94e2d5", "#89b4fa", "#7f849c", "#f5f7ff",
        ],
        shadow_alpha: 96,
    },
    BuiltinSpec {
        id: "emerald-night",
        name: "Emerald Night",
        name_ru: "Изумрудная ночь",
        description: "Deep pine forest dark canvas with vivid emerald status indicators.",
        base: ThemeMode::Dark,
        colors: [
            "#0f1715", "#0a100f", "#17221f", "#1e2c28", "#2b3d38", "#3d544d", "#edf6f2", "#a5bcb4",
            "#5ee0b0", "#107554", "#ffffff", "#23332f", "#2d413b", "#143d32", "#6be6a8", "#123c2c",
            "#f5c66e", "#ff9197", "#bd2f3c", "#5ce0c0", "#78c4ff", "#637d75", "#f4faf7",
        ],
        shadow_alpha: 100,
    },
    BuiltinSpec {
        id: "rose-pine",
        name: "Rose Pine",
        name_ru: "Розовая сосна",
        description: "Velvet indigo night palette with foam cyan and rose gold accents.",
        base: ThemeMode::Dark,
        colors: [
            "#191724", "#13111c", "#211f30", "#29263b", "#3a3652", "#4f4a6e", "#e0def4", "#b4b0ce",
            "#9ccfd8", "#336e7d", "#ffffff", "#302d45", "#3c3856", "#243c47", "#8fd9b6", "#1b3b34",
            "#f6c177", "#f288a4", "#ba3056", "#9ccfd8", "#c4a7e7", "#787394", "#f5f4fc",
        ],
        shadow_alpha: 98,
    },
    BuiltinSpec {
        id: "solarized-light",
        name: "Solarized Light",
        name_ru: "Солярис (светлая)",
        description: "Precision solarized cream workspace with high-contrast slate ink.",
        base: ThemeMode::Light,
        colors: [
            "#fdf6e3", "#eee8d5", "#f3eddc", "#fffbf0", "#ddd6c0", "#c4bca3", "#1c3238", "#4e6268",
            "#155c93", "#1a67a3", "#fffdf7", "#e7e0cb", "#dad2ba", "#d7e5ed", "#2d6b18", "#e1ecd6",
            "#8c5200", "#b52624", "#bc2825", "#176e66", "#1b659e", "#7c8682", "#fffbf0",
        ],
        shadow_alpha: 30,
    },
    BuiltinSpec {
        id: "high-contrast-light",
        name: "High Contrast Light",
        name_ru: "Высокий контраст (светлая)",
        description: "WCAG AAA accessibility light theme with pure white and stark outlines.",
        base: ThemeMode::Light,
        colors: [
            "#ffffff", "#f2f2f2", "#f7f7f7", "#ffffff", "#767676", "#222222", "#000000", "#333333",
            "#003c9e", "#003c9e", "#ffffff", "#e4e4e4", "#d2d2d2", "#d4e4ff", "#005229", "#d7f2e3",
            "#6e3800", "#940014", "#940014", "#00554d", "#003c9e", "#4a4a4a", "#ffffff",
        ],
        shadow_alpha: 40,
    },
    BuiltinSpec {
        id: "high-contrast-dark",
        name: "High Contrast Dark",
        name_ru: "Высокий контраст (тёмная)",
        description: "WCAG AAA accessibility dark theme with pure black and crisp white text.",
        base: ThemeMode::Dark,
        colors: [
            "#000000", "#0a0a0a", "#121212", "#181818", "#666666", "#d0d0d0", "#ffffff", "#e0e0e0",
            "#7dd3ff", "#0050b8", "#ffffff", "#242424", "#333333", "#003066", "#6effb3", "#003b1d",
            "#ffd966", "#ff94a2", "#a8001c", "#6ef7e0", "#8cc8ff", "#999999", "#ffffff",
        ],
        shadow_alpha: 140,
    },
    BuiltinSpec {
        id: "obsidian-mono",
        name: "Obsidian",
        name_ru: "Обсидиан",
        description: "Pure monochrome pitch-black OLED with matte off-white accent and zero color cast",
        base: ThemeMode::Dark,
        colors: [
            "#000000", "#080808", "#111113", "#18181b", "#242428", "#36363c", "#f4f4f5", "#9898a0",
            "#d4d4d8", "#f2f2f3", "#09090b", "#1c1c20", "#26262b", "#232328", "#6ee7b7", "#10281f",
            "#f3c97c", "#f59b9e", "#e5636b", "#d4d4d8", "#a1a1aa", "#52525b", "#f4f4f5",
        ],
        shadow_alpha: 112,
    },
    BuiltinSpec {
        id: "alabaster-mono",
        name: "Alabaster",
        name_ru: "Алебастр",
        description: "Pure monochrome off-white paper and ink with matte charcoal accent",
        base: ThemeMode::Light,
        colors: [
            "#ffffff", "#f4f4f5", "#f7f7f8", "#ffffff", "#e4e4e7", "#c8c8cf", "#141416", "#5c5c66",
            "#27272a", "#18181b", "#fafafa", "#ececef", "#e0e0e5", "#e8e8ec", "#116e43", "#e2f3ea",
            "#8f5106", "#ad252d", "#b4232c", "#3f3f46", "#18181b", "#71717a", "#ffffff",
        ],
        shadow_alpha: 28,
    },
];

impl BuiltinSpec {
    fn to_definition(&self) -> ThemeDefinition {
        ThemeDefinition {
            schema_version: THEME_SCHEMA_VERSION,
            id: self.id.into(),
            name: self.name.into(),
            name_ru: Some(self.name_ru.into()),
            author: Some("ThroneNext".into()),
            base: self.base,
            description: Some(self.description.into()),
            colors: ThemePalette {
                canvas: self.colors[0].into(),
                rail: self.colors[1].into(),
                panel: self.colors[2].into(),
                field: self.colors[3].into(),
                line: self.colors[4].into(),
                outline: self.colors[5].into(),
                text: self.colors[6].into(),
                subtle: self.colors[7].into(),
                tint: self.colors[8].into(),
                primary: self.colors[9].into(),
                on_primary: self.colors[10].into(),
                hovered: self.colors[11].into(),
                pressed: self.colors[12].into(),
                selected: self.colors[13].into(),
                positive: self.colors[14].into(),
                positive_bg: self.colors[15].into(),
                warning: self.colors[16].into(),
                error: self.colors[17].into(),
                danger: self.colors[18].into(),
                up: self.colors[19].into(),
                down: self.colors[20].into(),
                track: self.colors[21].into(),
                knob: self.colors[22].into(),
                shadow_alpha: self.shadow_alpha,
            },
            density: None,
            corner_style: None,
            font_scale: None,
        }
    }
}

pub fn builtin_themes() -> Vec<ThemeDefinition> {
    BUILTINS.iter().map(BuiltinSpec::to_definition).collect()
}

pub fn find_builtin(id: &str) -> Option<ThemeDefinition> {
    BUILTINS
        .iter()
        .find(|b| b.id == id)
        .map(BuiltinSpec::to_definition)
}

pub fn default_ui_dir() -> Result<PathBuf> {
    let root = if cfg!(windows) {
        env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support"))
    } else {
        env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    };
    let root = root.ok_or(Error::Unavailable)?;
    host_path(&root.join("ThroneNext-UI"))
}

/// Strictly validate a custom theme identifier: `^[a-z0-9][a-z0-9_-]{0,47}$`,
/// rejecting Windows reserved device names and built-in theme IDs.
pub fn validate_theme_id(id: &str) -> Result<()> {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 48 {
        return Err(Error::InvalidInput);
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(Error::InvalidInput);
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(Error::InvalidInput);
    }
    if matches!(
        id,
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com0"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt0"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
            | "system"
    ) {
        return Err(Error::InvalidInput);
    }
    if find_builtin(id).is_some() {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// Validate theme metadata strings matching `rust-ui::design::themes::CustomThemeFile::validate`.
fn validate_theme_text(s: &str, max_chars: usize) -> Result<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() || s.chars().count() > max_chars {
        return Err(Error::InvalidInput);
    }
    if s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{061c}'
                    | '\u{200b}'..='\u{200d}'
                    | '\u{feff}'
                    | '\u{2060}'
            )
    }) {
        return Err(Error::InvalidInput);
    }
    Ok(s.to_string())
}

/// Parse and normalize a `#RRGGBB` hex color string to `(r, g, b)` + lowercase hex.
pub fn parse_hex_color(input: &str) -> Result<(u8, u8, u8, String)> {
    let hex = input.strip_prefix('#').ok_or(Error::InvalidInput)?;
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::InvalidInput);
    }
    let r = u8::from_str_radix(&hex[0..2], 16).map_err(|_| Error::InvalidInput)?;
    let g = u8::from_str_radix(&hex[2..4], 16).map_err(|_| Error::InvalidInput)?;
    let b = u8::from_str_radix(&hex[4..6], 16).map_err(|_| Error::InvalidInput)?;
    Ok((r, g, b, format!("#{r:02x}{g:02x}{b:02x}")))
}

fn srgb_luminance(r: u8, g: u8, b: u8) -> f64 {
    let channel = |n: u8| {
        let x = f64::from(n) / 255.0;
        if x <= 0.04045 {
            x / 12.92
        } else {
            ((x + 0.055) / 1.055).powf(2.4)
        }
    };
    channel(r) * 0.2126 + channel(g) * 0.7152 + channel(b) * 0.0722
}

pub fn contrast_ratio(fg_hex: &str, bg_hex: &str) -> Result<f64> {
    let (fr, fg, fb, _) = parse_hex_color(fg_hex)?;
    let (br, bg, bb, _) = parse_hex_color(bg_hex)?;
    let l1 = srgb_luminance(fr, fg, fb);
    let l2 = srgb_luminance(br, bg, bb);
    let ratio = (l1.max(l2) + 0.05) / (l1.min(l2) + 0.05);
    Ok((ratio * 100.0).round() / 100.0)
}

impl ThemePalette {
    pub fn validate_and_normalize(&mut self) -> Result<()> {
        let fields = [
            &mut self.canvas,
            &mut self.rail,
            &mut self.panel,
            &mut self.field,
            &mut self.line,
            &mut self.outline,
            &mut self.text,
            &mut self.subtle,
            &mut self.tint,
            &mut self.primary,
            &mut self.on_primary,
            &mut self.hovered,
            &mut self.pressed,
            &mut self.selected,
            &mut self.positive,
            &mut self.positive_bg,
            &mut self.warning,
            &mut self.error,
            &mut self.danger,
            &mut self.up,
            &mut self.down,
            &mut self.track,
            &mut self.knob,
        ];
        for f in fields {
            let (_, _, _, normalized) = parse_hex_color(f)?;
            *f = normalized;
        }
        Ok(())
    }

    pub fn apply_overlay(&self, overlay: &PartialPalette) -> Result<Self> {
        let mut out = self.clone();
        macro_rules! merge {
            ($field:ident) => {
                if let Some(ref val) = overlay.$field {
                    let (_, _, _, norm) = parse_hex_color(val)?;
                    out.$field = norm;
                }
            };
        }
        merge!(canvas);
        merge!(rail);
        merge!(panel);
        merge!(field);
        merge!(line);
        merge!(outline);
        merge!(text);
        merge!(subtle);
        merge!(tint);
        merge!(primary);
        merge!(on_primary);
        merge!(hovered);
        merge!(pressed);
        merge!(selected);
        merge!(positive);
        merge!(positive_bg);
        merge!(warning);
        merge!(error);
        merge!(danger);
        merge!(up);
        merge!(down);
        merge!(track);
        merge!(knob);
        if let Some(alpha) = overlay.shadow_alpha {
            out.shadow_alpha = alpha;
        }
        out.validate_and_normalize()?;
        Ok(out)
    }

    pub fn contrast_report(&self) -> ContrastReport {
        let pairs: &[(&str, &str, &str)] = &[
            ("text/canvas", &self.text, &self.canvas),
            ("text/rail", &self.text, &self.rail),
            ("text/panel", &self.text, &self.panel),
            ("text/field", &self.text, &self.field),
            ("subtle/canvas", &self.subtle, &self.canvas),
            ("subtle/rail", &self.subtle, &self.rail),
            ("subtle/panel", &self.subtle, &self.panel),
            ("subtle/field", &self.subtle, &self.field),
            ("tint/canvas", &self.tint, &self.canvas),
            ("tint/rail", &self.tint, &self.rail),
            ("tint/panel", &self.tint, &self.panel),
            ("tint/field", &self.tint, &self.field),
            ("tint/selected", &self.tint, &self.selected),
            ("on_primary/primary", &self.on_primary, &self.primary),
            ("on_primary/danger", &self.on_primary, &self.danger),
            ("positive/canvas", &self.positive, &self.canvas),
            ("positive/rail", &self.positive, &self.rail),
            ("positive/panel", &self.positive, &self.panel),
            ("positive/field", &self.positive, &self.field),
            ("positive/positive_bg", &self.positive, &self.positive_bg),
            ("warning/canvas", &self.warning, &self.canvas),
            ("warning/rail", &self.warning, &self.rail),
            ("warning/panel", &self.warning, &self.panel),
            ("warning/field", &self.warning, &self.field),
            ("error/canvas", &self.error, &self.canvas),
            ("error/rail", &self.error, &self.rail),
            ("error/panel", &self.error, &self.panel),
            ("error/field", &self.error, &self.field),
        ];
        let mut checks = Vec::with_capacity(pairs.len());
        let mut warnings = Vec::new();
        let mut min_ratio = f64::INFINITY;
        let mut aa_passed = true;
        let mut aaa_passed = true;
        for &(label, fg, bg) in pairs {
            let ratio = contrast_ratio(fg, bg).unwrap_or(1.0);
            let aa = ratio >= 4.5;
            let aaa = ratio >= 7.0;
            if ratio < min_ratio {
                min_ratio = ratio;
            }
            if !aa {
                aa_passed = false;
                warnings.push(format!(
                    "{label} ({fg} on {bg}) contrast is {ratio:.2}:1 (< 4.5:1 WCAG AA)"
                ));
            }
            if !aaa {
                aaa_passed = false;
            }
            checks.push(ContrastCheck {
                pair: label.into(),
                fg: fg.into(),
                bg: bg.into(),
                ratio,
                aa_pass: aa,
                aaa_pass: aaa,
            });
        }
        ContrastReport {
            aa_passed,
            aaa_passed,
            min_ratio: if min_ratio.is_finite() {
                min_ratio
            } else {
                1.0
            },
            warnings,
            checks,
        }
    }
}

pub fn theme_schema_json() -> Value {
    json!({
        "schema_version": THEME_SCHEMA_VERSION,
        "id_pattern": "^[a-z0-9][a-z0-9_-]{0,47}$",
        "max_file_bytes": MAX_THEME_BYTES,
        "max_custom_themes": MAX_CUSTOM_THEMES,
        "base_modes": ["light", "dark"],
        "builtin_ids": BUILTINS.iter().map(|b| b.id).collect::<Vec<_>>(),
        "file_fields": {
            "deny_unknown_fields": true,
            "required": ["schema_version", "id", "name", "base"],
            "optional": ["name_ru", "author", "description", "colors", "density", "corner_style", "font_scale"]
        },
        "tokens": {
            "canvas": "Main window background surface (#RRGGBB)",
            "rail": "Sidebar / navigation rail background (#RRGGBB)",
            "panel": "Card / grouped section background (#RRGGBB)",
            "field": "Text input and elevated interactive control fill (#RRGGBB)",
            "line": "Subtle divider and hairline separator (#RRGGBB)",
            "outline": "Interactive widget border stroke (#RRGGBB)",
            "text": "Primary foreground copy (#RRGGBB)",
            "subtle": "Secondary/muted foreground labels (#RRGGBB)",
            "tint": "Interactive accent text, links, focus ring (#RRGGBB)",
            "primary": "Primary CTA button fill (#RRGGBB)",
            "on_primary": "Foreground text on primary/danger fills (#RRGGBB)",
            "hovered": "Hover state fill for buttons and list rows (#RRGGBB)",
            "pressed": "Active/pressed state fill (#RRGGBB)",
            "selected": "Selected row/chip/tab background (#RRGGBB)",
            "positive": "Connected/healthy status foreground (#RRGGBB)",
            "positive_bg": "Connected/healthy badge background (#RRGGBB)",
            "warning": "Warning text and indicator color (#RRGGBB)",
            "error": "Error text and validation color (#RRGGBB)",
            "danger": "Destructive action button fill (#RRGGBB)",
            "up": "Upload speed / telemetry series color (#RRGGBB)",
            "down": "Download speed / telemetry series color (#RRGGBB)",
            "track": "Toggle switch inactive track color (#RRGGBB)",
            "knob": "Toggle switch knob fill (#RRGGBB)",
            "shadow_alpha": "Drop shadow black alpha channel (integer 0..=255)"
        },
        "ui_customization": {
            "theme_preset": "Either 'system', one of the 14 built-in IDs (including pure monochrome 'obsidian-mono' and 'alabaster-mono'), or 'custom:<id>'",
            "accent_override": "Optional #RRGGBB hex color overriding primary/tint or null",
            "density": ["compact", "standard", "comfortable"],
            "corner_style": ["sharp", "apple", "soft"],
            "font_scale": { "type": "integer", "min": 85, "max": 130, "default": 100 },
            "compact_sidebar": { "type": "boolean", "default": false },
            "show_speed_graph": { "type": "boolean", "default": true },
            "lang": ["ru", "en"],
            "reduce_motion": { "type": "boolean", "default": false },
            "close_to_tray": { "type": "boolean", "default": true },
            "log_limit": { "type": "integer", "min": 200, "max": 10000, "default": 2000 }
        },
        "wcag": {
            "aa_normal_text_min": 4.5,
            "aaa_normal_text_min": 7.0,
            "checked_pairs": [
                "text over canvas/rail/panel/field",
                "subtle over canvas/rail/panel/field",
                "tint over canvas/rail/panel/field/selected",
                "on_primary over primary/danger",
                "positive over canvas/rail/panel/field/positive_bg",
                "warning over canvas/rail/panel/field",
                "error over canvas/rail/panel/field"
            ]
        }
    })
}

// --- Safe filesystem helpers for <ui_dir>/ui.json and <ui_dir>/themes/<id>.json ---

fn is_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || meta.file_attributes() & 0x0400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn ensure_safe_dir(dir: &Path, create: bool) -> Result<PathBuf> {
    let native = host_path(dir)?;
    if create {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = fs::DirBuilder::new();
            b.recursive(true).mode(0o700);
            b.create(&native).map_err(|_| Error::Io)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(&native).map_err(|_| Error::Io)?;
        }
    }
    // Check directory itself and immediate parent aren't symlinks/reparse points.
    let meta = fs::symlink_metadata(&native).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Error::NotFound,
        _ => Error::PermissionDenied,
    })?;
    if is_reparse(&meta) || !meta.is_dir() {
        return Err(Error::PermissionDenied);
    }
    Ok(native)
}

fn read_regular_nofollow(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let native = host_path(path)?;
    let pre = fs::symlink_metadata(&native).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Error::NotFound,
        _ => Error::PermissionDenied,
    })?;
    if is_reparse(&pre) || !pre.is_file() {
        return Err(Error::PermissionDenied);
    }
    if pre.len() > max_bytes as u64 {
        return Err(Error::LimitExceeded);
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x20000); // O_NOFOLLOW
    }
    let file = opts.open(&native).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Error::NotFound,
        _ => Error::PermissionDenied,
    })?;
    let meta = file.metadata().map_err(|_| Error::Io)?;
    if is_reparse(&meta) || !meta.is_file() {
        return Err(Error::PermissionDenied);
    }
    if meta.len() > max_bytes as u64 {
        return Err(Error::LimitExceeded);
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| Error::Io)?;
    if buf.len() > max_bytes {
        return Err(Error::LimitExceeded);
    }
    Ok(buf)
}

fn atomic_write_file(path: &Path, data: &[u8]) -> Result<()> {
    let native = host_path(path)?;
    let parent = native.parent().ok_or(Error::InvalidInput)?;
    ensure_safe_dir(parent, true)?;
    match fs::symlink_metadata(&native) {
        Ok(meta) if is_reparse(&meta) || !meta.is_file() => return Err(Error::PermissionDenied),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::PermissionDenied),
    }
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|_| Error::Io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tmp
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600));
    }
    tmp.write_all(data)
        .and_then(|()| tmp.as_file().sync_all())
        .map_err(|_| Error::Io)?;
    tmp.persist(&native).map_err(|_| Error::Io)?;
    #[cfg(unix)]
    if let Ok(dir_handle) = fs::File::open(parent) {
        let _ = dir_handle.sync_all();
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct ThemeStore {
    ui_dir: PathBuf,
}

pub struct SaveThemeRequest<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub name_ru: Option<String>,
    pub description: Option<String>,
    pub author: Option<String>,
    pub base: ThemeMode,
    pub inherit_from: Option<&'a str>,
    pub colors: &'a PartialPalette,
    pub density: Option<Density>,
    pub corner_style: Option<CornerStyle>,
    pub font_scale: Option<u16>,
    pub apply: bool,
}

impl ThemeStore {
    pub fn new(ui_dir: PathBuf) -> Result<Self> {
        let ui_dir = host_path(&ui_dir)?;
        Ok(Self { ui_dir })
    }

    pub fn ui_dir(&self) -> &Path {
        &self.ui_dir
    }

    pub fn themes_dir(&self) -> PathBuf {
        self.ui_dir.join("themes")
    }

    pub fn prefs_path(&self) -> PathBuf {
        self.ui_dir.join("ui.json")
    }

    pub fn custom_theme_path(&self, id: &str) -> Result<PathBuf> {
        validate_theme_id(id)?;
        host_path(&self.themes_dir().join(format!("{id}.json")))
    }

    pub fn list_custom(&self) -> Result<Vec<ThemeDefinition>> {
        let dir = self.themes_dir();
        let native = match ensure_safe_dir(&dir, false) {
            Ok(d) => d,
            Err(Error::NotFound) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut out = Vec::new();
        for entry in fs::read_dir(&native).map_err(|_| Error::Io)? {
            let entry = entry.map_err(|_| Error::Io)?;
            let name = entry.file_name();
            let Some(stem) = name.to_str().and_then(|s| s.strip_suffix(".json")) else {
                continue;
            };
            if validate_theme_id(stem).is_err() {
                continue;
            }
            let path = dir.join(&name);
            if let Ok(mut def) = self.read_custom_file(&path, stem) {
                def.id = stem.to_string();
                out.push(def);
                if out.len() >= MAX_CUSTOM_THEMES {
                    break;
                }
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    fn read_custom_file(&self, path: &Path, expected_id: &str) -> Result<ThemeDefinition> {
        let raw = read_regular_nofollow(path, MAX_THEME_BYTES)?;
        let val = strict_json(&raw, MAX_THEME_BYTES)?;
        let parsed: RawCustomThemeFile =
            serde_json::from_value(val).map_err(|_| Error::InvalidInput)?;
        if parsed.schema_version != THEME_SCHEMA_VERSION {
            return Err(Error::VersionMismatch);
        }
        if parsed.id != expected_id {
            return Err(Error::InvalidInput);
        }
        let name = validate_theme_text(&parsed.name, 64)?;
        let name_ru = parsed
            .name_ru
            .filter(|s| !s.is_empty())
            .map(|s| validate_theme_text(&s, 64))
            .transpose()?;
        let author = parsed
            .author
            .filter(|s| !s.is_empty())
            .map(|s| validate_theme_text(&s, 64))
            .transpose()?;
        let description = parsed
            .description
            .filter(|s| !s.is_empty())
            .map(|s| validate_theme_text(&s, 256))
            .transpose()?;
        if let Some(scale) = parsed.font_scale
            && !(85..=130).contains(&scale)
        {
            return Err(Error::InvalidInput);
        }
        let fallback_id = match parsed.base {
            ThemeMode::Light => "apple-light",
            ThemeMode::Dark => "apple-dark",
        };
        let fallback = find_builtin(fallback_id).ok_or(Error::Internal)?;
        let colors = fallback.colors.apply_overlay(&parsed.colors)?;
        Ok(ThemeDefinition {
            schema_version: THEME_SCHEMA_VERSION,
            id: expected_id.to_string(),
            name,
            name_ru,
            author,
            base: parsed.base,
            description,
            colors,
            density: parsed.density,
            corner_style: parsed.corner_style,
            font_scale: parsed.font_scale,
        })
    }

    pub fn get_theme(&self, id_or_ref: &str) -> Result<(ThemeDefinition, bool, ContrastReport)> {
        if let Some(custom_id) = id_or_ref.strip_prefix("custom:") {
            let path = self.custom_theme_path(custom_id)?;
            let def = self.read_custom_file(&path, custom_id)?;
            let report = def.colors.contrast_report();
            return Ok((def, true, report));
        }
        if let Some(builtin) = find_builtin(id_or_ref) {
            let report = builtin.colors.contrast_report();
            return Ok((builtin, false, report));
        }
        let path = self.custom_theme_path(id_or_ref)?;
        let def = self.read_custom_file(&path, id_or_ref)?;
        let report = def.colors.contrast_report();
        Ok((def, true, report))
    }

    pub fn save_custom(
        &self,
        req: SaveThemeRequest<'_>,
    ) -> Result<(ThemeDefinition, ContrastReport, PathBuf)> {
        validate_theme_id(req.id)?;
        let name = validate_theme_text(req.name, 64)?;
        let name_ru = req
            .name_ru
            .filter(|s| !s.is_empty())
            .map(|s| validate_theme_text(&s, 64))
            .transpose()?;
        let description = req
            .description
            .filter(|s| !s.is_empty())
            .map(|d| validate_theme_text(&d, 256))
            .transpose()?;
        let author = req
            .author
            .filter(|s| !s.is_empty())
            .map(|a| validate_theme_text(&a, 64))
            .transpose()?;
        if let Some(scale) = req.font_scale
            && !(85..=130).contains(&scale)
        {
            return Err(Error::InvalidInput);
        }

        let inherit_id = req.inherit_from.unwrap_or(match req.base {
            ThemeMode::Light => "apple-light",
            ThemeMode::Dark => "apple-dark",
        });
        let (base_def, _, _) = self.get_theme(inherit_id)?;
        let colors = base_def.colors.apply_overlay(req.colors)?;
        let report = colors.contrast_report();

        let def = ThemeDefinition {
            schema_version: THEME_SCHEMA_VERSION,
            id: req.id.to_string(),
            name,
            name_ru,
            author,
            base: req.base,
            description,
            colors,
            density: req.density,
            corner_style: req.corner_style,
            font_scale: req.font_scale,
        };

        let bytes = serde_json::to_vec_pretty(&def).map_err(|_| Error::Internal)?;
        if bytes.len() > MAX_THEME_BYTES {
            return Err(Error::LimitExceeded);
        }
        ensure_safe_dir(&self.ui_dir, true)?;
        let path = self.custom_theme_path(req.id)?;
        atomic_write_file(&path, &bytes)?;

        if req.apply {
            let mut patch = Map::new();
            patch.insert(
                "theme_preset".into(),
                Value::String(format!("custom:{}", req.id)),
            );
            patch.insert(
                "theme".into(),
                Value::String(match req.base {
                    ThemeMode::Light => "light".into(),
                    ThemeMode::Dark => "dark".into(),
                }),
            );
            if let Some(density) = req.density {
                patch.insert("density".into(), json!(density));
            }
            if let Some(corner_style) = req.corner_style {
                patch.insert("corner_style".into(), json!(corner_style));
            }
            if let Some(font_scale) = req.font_scale {
                patch.insert("font_scale".into(), json!(font_scale));
            }
            self.update_ui_prefs(&patch)?;
        }

        Ok((def, report, path))
    }

    pub fn delete_custom(&self, id: &str) -> Result<bool> {
        let path = self.custom_theme_path(id)?;
        let native = host_path(&path)?;
        let meta = fs::symlink_metadata(&native).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Error::NotFound,
            _ => Error::PermissionDenied,
        })?;
        if is_reparse(&meta) || !meta.is_file() {
            return Err(Error::PermissionDenied);
        }
        fs::remove_file(&native).map_err(|_| Error::Io)?;

        let mut reverted = false;
        if let Ok(prefs) = self.read_ui_prefs() {
            let active_preset = prefs.get("theme_preset").and_then(Value::as_str);
            if active_preset == Some(&format!("custom:{id}")) || active_preset == Some(id) {
                let mut patch = Map::new();
                patch.insert("theme_preset".into(), Value::String("system".into()));
                patch.insert("theme".into(), Value::String("system".into()));
                self.update_ui_prefs(&patch)?;
                reverted = true;
            }
        }
        Ok(reverted)
    }

    pub fn read_ui_prefs(&self) -> Result<Map<String, Value>> {
        let path = self.prefs_path();
        let raw = match read_regular_nofollow(&path, MAX_PREFS_BYTES) {
            Ok(bytes) => bytes,
            Err(Error::NotFound) => return Ok(default_ui_prefs()),
            Err(e) => return Err(e),
        };
        let value = strict_json(&raw, MAX_PREFS_BYTES)?;
        let mut obj = value.as_object().cloned().ok_or(Error::InvalidInput)?;
        // Backfill standard defaults for missing keys without erasing extra keys.
        for (k, v) in default_ui_prefs() {
            obj.entry(k).or_insert(v);
        }
        Ok(obj)
    }

    pub fn update_ui_prefs(&self, patch: &Map<String, Value>) -> Result<Map<String, Value>> {
        let mut prefs = self.read_ui_prefs()?;
        for (key, value) in patch {
            match key.as_str() {
                "lang" => {
                    let s = value.as_str().ok_or(Error::InvalidInput)?;
                    if !matches!(s, "ru" | "en") {
                        return Err(Error::InvalidInput);
                    }
                    prefs.insert(key.clone(), Value::String(s.into()));
                }
                "theme" => {
                    let s = value.as_str().ok_or(Error::InvalidInput)?;
                    if !matches!(s, "system" | "light" | "dark") {
                        return Err(Error::InvalidInput);
                    }
                    prefs.insert(key.clone(), Value::String(s.into()));
                }
                "theme_preset" => {
                    let s = value.as_str().ok_or(Error::InvalidInput)?;
                    if s == "system" {
                        prefs.insert("theme_preset".into(), Value::String("system".into()));
                        if !patch.contains_key("theme") {
                            prefs.insert("theme".into(), Value::String("system".into()));
                        }
                    } else if let Some(b) = find_builtin(s) {
                        prefs.insert("theme_preset".into(), Value::String(b.id));
                        if !patch.contains_key("theme") {
                            prefs.insert(
                                "theme".into(),
                                Value::String(match b.base {
                                    ThemeMode::Light => "light".into(),
                                    ThemeMode::Dark => "dark".into(),
                                }),
                            );
                        }
                    } else if let Some(cid) = s.strip_prefix("custom:") {
                        let (def, _, _) = self.get_theme(&format!("custom:{cid}"))?;
                        prefs.insert(
                            "theme_preset".into(),
                            Value::String(format!("custom:{cid}")),
                        );
                        if !patch.contains_key("theme") {
                            prefs.insert(
                                "theme".into(),
                                Value::String(match def.base {
                                    ThemeMode::Light => "light".into(),
                                    ThemeMode::Dark => "dark".into(),
                                }),
                            );
                        }
                    } else {
                        return Err(Error::NotFound);
                    }
                }
                "accent_override" => {
                    if value.is_null() {
                        prefs.insert(key.clone(), Value::Null);
                    } else {
                        let s = value.as_str().ok_or(Error::InvalidInput)?;
                        let (_, _, _, norm) = parse_hex_color(s)?;
                        prefs.insert(key.clone(), Value::String(norm));
                    }
                }
                "density" => {
                    let s = value.as_str().ok_or(Error::InvalidInput)?;
                    if !matches!(s, "compact" | "standard" | "comfortable") {
                        return Err(Error::InvalidInput);
                    }
                    prefs.insert(key.clone(), Value::String(s.into()));
                }
                "corner_style" => {
                    let s = value.as_str().ok_or(Error::InvalidInput)?;
                    if !matches!(s, "sharp" | "apple" | "soft") {
                        return Err(Error::InvalidInput);
                    }
                    prefs.insert(key.clone(), Value::String(s.into()));
                }
                "font_scale" => {
                    let n = value.as_u64().ok_or(Error::InvalidInput)?;
                    if !(85..=130).contains(&n) {
                        return Err(Error::InvalidInput);
                    }
                    prefs.insert(key.clone(), json!(n));
                }
                "log_limit" => {
                    let n = value.as_u64().ok_or(Error::InvalidInput)?;
                    if !(200..=10000).contains(&n) {
                        return Err(Error::InvalidInput);
                    }
                    prefs.insert(key.clone(), json!(n));
                }
                "compact_sidebar" | "show_speed_graph" | "reduce_motion" | "close_to_tray"
                | "hotkeys" | "clipboard_timeout" | "remember_selection" => {
                    let b = value.as_bool().ok_or(Error::InvalidInput)?;
                    prefs.insert(key.clone(), Value::Bool(b));
                }
                _ => return Err(Error::InvalidInput),
            }
        }
        let bytes = serde_json::to_vec_pretty(&Value::Object(prefs.clone()))
            .map_err(|_| Error::Internal)?;
        if bytes.len() > MAX_PREFS_BYTES {
            return Err(Error::LimitExceeded);
        }
        ensure_safe_dir(&self.ui_dir, true)?;
        atomic_write_file(&self.prefs_path(), &bytes)?;
        Ok(prefs)
    }
}

fn default_ui_prefs() -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("lang".into(), json!("ru"));
    m.insert("theme".into(), json!("system"));
    m.insert("theme_preset".into(), json!("system"));
    m.insert("accent_override".into(), Value::Null);
    m.insert("density".into(), json!("standard"));
    m.insert("font_scale".into(), json!(100));
    m.insert("corner_style".into(), json!("apple"));
    m.insert("compact_sidebar".into(), json!(false));
    m.insert("show_speed_graph".into(), json!(true));
    m.insert("reduce_motion".into(), json!(false));
    m.insert("close_to_tray".into(), json!(true));
    m.insert("hotkeys".into(), json!(false));
    m.insert("clipboard_timeout".into(), json!(true));
    m.insert("remember_selection".into(), json!(true));
    m.insert("log_limit".into(), json!(2000));
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_14_builtin_themes_pass_wcag_aa_and_high_contrast_pass_aaa() {
        let themes = builtin_themes();
        assert_eq!(themes.len(), 14);
        assert!(themes.iter().any(|t| t.id == "obsidian-mono"));
        assert!(themes.iter().any(|t| t.id == "alabaster-mono"));
        for theme in &themes {
            let report = theme.colors.contrast_report();
            assert!(
                report.aa_passed,
                "builtin theme '{}' failed WCAG AA: {:?}",
                theme.id, report.warnings
            );
            if theme.id.starts_with("high-contrast-") {
                assert!(
                    report.aaa_passed,
                    "high-contrast theme '{}' failed WCAG AAA (min={}): {:?}",
                    theme.id, report.min_ratio, report.checks
                );
            }
        }
    }

    #[test]
    fn theme_id_rejects_traversal_reserved_and_builtin_names() {
        for bad in [
            "",
            "../evil",
            "a/b",
            "a\\b",
            "UpperCase",
            "-leading-dash",
            "_leading_underscore",
            "con",
            "nul",
            "com0",
            "com1",
            "lpt0",
            "lpt9",
            "system",
            "apple-dark",
            "obsidian-mono",
            "alabaster-mono",
            &"a".repeat(49),
        ] {
            assert!(validate_theme_id(bad).is_err(), "should reject id: {bad}");
        }
        for ok in ["ocean-breeze", "cyber_punk_2077", "a", &"a".repeat(48)] {
            assert!(validate_theme_id(ok).is_ok(), "should accept id: {ok}");
        }
    }

    #[test]
    fn custom_theme_lifecycle_and_prefs_preservation() {
        let dir = tempfile::tempdir().unwrap();
        let store = ThemeStore::new(dir.path().to_path_buf()).unwrap();
        // Seed UI-owned fields in ui.json to verify preservation.
        fs::write(
            store.prefs_path(),
            r#"{"lang":"ru","favorites":[1,2],"selected":42}"#,
        )
        .unwrap();

        let overlay = PartialPalette {
            primary: Some("#2563EB".into()),
            ..Default::default()
        };
        let (saved, report, path) = store
            .save_custom(SaveThemeRequest {
                id: "ocean-night",
                name: "Ocean Night",
                name_ru: Some("Океанская ночь".into()),
                description: Some("Deep blue theme".into()),
                author: Some("Agent".into()),
                base: ThemeMode::Dark,
                inherit_from: Some("apple-dark"),
                colors: &overlay,
                density: Some(Density::Compact),
                corner_style: Some(CornerStyle::Soft),
                font_scale: Some(105),
                apply: true,
            })
            .unwrap();
        assert_eq!(saved.colors.primary, "#2563eb");
        assert_eq!(saved.base, ThemeMode::Dark);
        assert!(report.aa_passed);
        assert!(path.exists());

        // Verify saved file uses exact rust-ui schema v1 keys (no unknown keys).
        let on_disk: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let obj = on_disk.as_object().unwrap();
        assert_eq!(obj["schema_version"], json!(1));
        assert_eq!(obj["base"], json!("dark"));
        assert!(obj.get("colors").is_some());
        assert!(obj.get("palette").is_none());
        assert!(obj.get("mode").is_none());

        let prefs = store.read_ui_prefs().unwrap();
        assert_eq!(prefs["theme_preset"], json!("custom:ocean-night"));
        assert_eq!(prefs["theme"], json!("dark"));
        assert_eq!(prefs["density"], json!("compact"));
        assert_eq!(prefs["corner_style"], json!("soft"));
        assert_eq!(prefs["font_scale"], json!(105));
        assert_eq!(prefs["favorites"], json!([1, 2]));
        assert_eq!(prefs["selected"], json!(42));

        // Verify minimal custom theme file written by rust-ui (omitted colors) loads cleanly.
        let minimal_path = store.themes_dir().join("minimal-dark.json");
        fs::write(
            &minimal_path,
            r#"{"schema_version":1,"id":"minimal-dark","name":"Minimal Dark","base":"dark"}"#,
        )
        .unwrap();
        let (loaded_min, is_custom, min_report) = store.get_theme("minimal-dark").unwrap();
        assert!(is_custom);
        assert_eq!(loaded_min.base, ThemeMode::Dark);
        assert_eq!(loaded_min.colors.canvas, "#1b1d21");
        assert!(min_report.aa_passed);

        let reverted = store.delete_custom("ocean-night").unwrap();
        assert!(reverted);
        let prefs_after = store.read_ui_prefs().unwrap();
        assert_eq!(prefs_after["theme_preset"], json!("system"));
        assert_eq!(prefs_after["theme"], json!("system"));
        assert_eq!(prefs_after["selected"], json!(42));
    }
}
