//! MCP tool registry, JSON Schemas, access-mode enforcement, and handlers.

use crate::{
    core_bridge::{BridgeError, CoreBridge},
    redact::{redact_group_info, redact_profile_info, redact_route, redact_settings, redact_value},
    themes::{
        CornerStyle, Density, PartialPalette, SaveThemeRequest, ThemeMode, ThemeStore,
        builtin_themes, theme_schema_json,
    },
};
use serde_json::{Map, Value, json};
use std::{net::IpAddr, time::Duration};
use throne_ipc::{Command, Reply};
use throne_model::{
    Action, DnsFinal, DnsStrategy, Error, Probe, Route, Stack, Start, Target, TestKind,
    TrafficScope,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessMode {
    ReadOnly,
    Themes,
    Full,
}

impl AccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::Themes => "themes",
            Self::Full => "full",
        }
    }

    pub fn allows_theme_write(self) -> bool {
        matches!(self, Self::Themes | Self::Full)
    }

    pub fn allows_core_write(self) -> bool {
        matches!(self, Self::Full)
    }
}

#[derive(Debug)]
pub struct ToolError {
    pub code: &'static str,
    pub message: String,
    pub hint: Option<String>,
}

impl ToolError {
    pub fn invalid(msg: impl Into<String>) -> Self {
        Self {
            code: "invalid_arguments",
            message: msg.into(),
            hint: None,
        }
    }

    pub fn denied(msg: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            code: "permission_denied",
            message: msg.into(),
            hint: Some(hint.into()),
        }
    }

    pub fn from_bridge(err: BridgeError) -> Self {
        Self {
            code: err.code,
            message: err.message,
            hint: err.hint,
        }
    }

    pub fn from_model(err: Error, context: &str) -> Self {
        Self {
            code: match err {
                Error::InvalidInput => "invalid_input",
                Error::NotFound => "not_found",
                Error::Conflict => "conflict",
                Error::PermissionDenied => "permission_denied",
                Error::LimitExceeded => "limit_exceeded",
                _ => "error",
            },
            message: format!("{context}: {err:?}"),
            hint: None,
        }
    }

    pub fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("error".into(), json!(self.code));
        obj.insert("message".into(), json!(self.message));
        if let Some(ref hint) = self.hint {
            obj.insert("hint".into(), json!(hint));
        }
        Value::Object(obj)
    }
}

pub fn list_tools() -> Value {
    json!([
        // --- Diagnostics (7) ---
        tool_def(
            "status_get",
            "Get current VPN runtime status, active profile/route IDs (no secrets), mixed port, system proxy/DNS/TUN flags, recovery state, and core capabilities.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            true,
            false
        ),
        tool_def(
            "diagnostics_snapshot",
            "Collect a comprehensive redacted diagnostic report in one call: runtime status, redacted settings, live stats, counts of groups/profiles/routes/backups, recent warnings/errors, engine/UI paths, and active theme.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            true,
            false
        ),
        tool_def(
            "logs_tail",
            "Read the latest redacted runtime log entries captured during this session, optionally filtered by severity level or substring.",
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 },
                    "level": { "type": "string", "enum": ["info", "warn", "error"] },
                    "query": { "type": "string", "maxLength": 200 }
                },
                "additionalProperties": false
            }),
            true,
            false
        ),
        tool_def(
            "route_explain",
            "Explain which routing rule and outbound will match a target (domain, IP, port, process) on a given or default route.",
            json!({
                "type": "object",
                "properties": {
                    "route_id": { "type": "integer", "minimum": 0 },
                    "domain": { "type": "string" },
                    "ip": { "type": "string" },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "process": { "type": "string" },
                    "network": { "type": "string", "enum": ["tcp", "udp"] },
                    "protocol": { "type": "string" }
                },
                "additionalProperties": false
            }),
            true,
            false
        ),
        tool_def(
            "traffic_stats",
            "Get live telemetry totals and paginated historical traffic usage by profile or application (no secrets).",
            json!({
                "type": "object",
                "properties": {
                    "scope": { "type": "string", "enum": ["profiles", "apps"], "default": "profiles" },
                    "from": { "type": "integer", "default": 0 },
                    "until": { "type": "integer" },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                },
                "additionalProperties": false
            }),
            true,
            false
        ),
        tool_def(
            "profile_test",
            "Run a safe latency/reachability probe ('tcp' or 'url') for up to 32 profile IDs and optionally inspect an AutoSelector plan.",
            json!({
                "type": "object",
                "properties": {
                    "ids": {
                        "type": "array",
                        "items": { "type": "integer", "minimum": 0 },
                        "maxItems": 32
                    },
                    "kind": { "type": "string", "enum": ["tcp", "url"], "default": "tcp" },
                    "selector_profile_id": { "type": "integer", "minimum": 0 },
                    "timeout_secs": { "type": "integer", "minimum": 2, "maximum": 45, "default": 15 }
                },
                "additionalProperties": false
            }),
            true,
            false
        ),
        tool_def(
            "config_validate",
            "Dry-run validate a profile + route configuration against the real sing-box/xray engine check before connecting.",
            json!({
                "type": "object",
                "required": ["profile_id"],
                "properties": {
                    "profile_id": { "type": "integer", "minimum": 0 },
                    "route_id": { "type": "integer", "minimum": 0 },
                    "system_proxy": { "type": "boolean", "default": false },
                    "tun": { "type": "boolean", "default": false },
                    "system_dns": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }),
            true,
            false
        ),
        // --- Control (11) ---
        tool_def(
            "groups_list",
            "List profile groups and subscription metadata (subscription URLs and HWID secrets are never exposed).",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            true,
            false
        ),
        tool_def(
            "profiles_list",
            "List profiles with safe metadata only (ID, name, protocol, host/port, latency, traffic). Passwords, UUIDs, private keys, and tokens are never returned.",
            json!({
                "type": "object",
                "properties": {
                    "group_id": { "type": "integer", "minimum": 0 },
                    "search": { "type": "string", "maxLength": 120 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                },
                "additionalProperties": false
            }),
            true,
            false
        ),
        tool_def(
            "routes_list",
            "List configured routing tables; optionally include full sanitized rule lists (remote URLs and origins are redacted).",
            json!({
                "type": "object",
                "properties": {
                    "include_rules": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }),
            true,
            false
        ),
        tool_def(
            "exceptions_list",
            "List current direct-bypass routing exceptions for a specific route or across all routes.",
            json!({
                "type": "object",
                "properties": {
                    "route_id": { "type": "integer", "minimum": 0 }
                },
                "additionalProperties": false
            }),
            true,
            false
        ),
        tool_def(
            "exception_add",
            "Add one or more direct-bypass routing exceptions (domains, suffixes, IPs/CIDRs, process_name:foo.exe, process_path:...) to target route(s). Requires --mode full.",
            json!({
                "type": "object",
                "required": ["entries"],
                "properties": {
                    "entries": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1, "maxLength": 512 },
                        "minItems": 1,
                        "maxItems": 64
                    },
                    "route_id": { "type": "integer", "minimum": 0 },
                    "route_ids": {
                        "type": "array",
                        "items": { "type": "integer", "minimum": 0 },
                        "minItems": 1,
                        "maxItems": 64
                    }
                },
                "additionalProperties": false
            }),
            false,
            false
        ),
        tool_def(
            "exception_remove",
            "Remove one or more direct-bypass routing exceptions from target route(s). Requires --mode full.",
            json!({
                "type": "object",
                "required": ["entries"],
                "properties": {
                    "entries": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1, "maxLength": 512 },
                        "minItems": 1,
                        "maxItems": 64
                    },
                    "route_id": { "type": "integer", "minimum": 0 },
                    "route_ids": {
                        "type": "array",
                        "items": { "type": "integer", "minimum": 0 },
                        "minItems": 1,
                        "maxItems": 64
                    }
                },
                "additionalProperties": false
            }),
            false,
            true
        ),
        tool_def(
            "settings_get",
            "Read current redacted VPN core settings (mixed inbound, DNS, TLS defaults, TUN, bypass list, test/refresh settings). Credentials are redacted.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            true,
            false
        ),
        tool_def(
            "settings_update",
            "Safely patch core settings (DNS, TLS defaults, TUN, network/mixed port, bypass list, stats/test options). Requires --mode full and an idle VPN session.",
            json!({
                "type": "object",
                "properties": {
                    "mixed_enabled": { "type": "boolean" },
                    "mixed_port": { "type": "integer", "minimum": 0, "maximum": 65535 },
                    "stats": { "type": "boolean" },
                    "retention_days": { "type": "integer", "minimum": 1, "maximum": 3650 },
                    "refresh_minutes": { "type": "integer", "minimum": 0, "maximum": 43200 },
                    "route_refresh_minutes": { "type": "integer", "minimum": 0, "maximum": 43200 },
                    "test_timeout_ms": { "type": "integer", "minimum": 500, "maximum": 60000 },
                    "test_concurrency": { "type": "integer", "minimum": 1, "maximum": 64 },
                    "test_url": { "type": "string" },
                    "mozilla_certs": { "type": "boolean" },
                    "bypass": { "type": "array", "items": { "type": "string" }, "maxItems": 128 },
                    "dns": {
                        "type": "object",
                        "properties": {
                            "direct": { "type": "string" },
                            "remote": { "type": "string" },
                            "final_server": { "type": "string", "enum": ["direct", "remote"] },
                            "route_rules": { "type": "boolean" },
                            "strategy": { "type": "string", "enum": ["auto", "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"] },
                            "cache_capacity": { "type": "integer", "minimum": 0, "maximum": 1000000 },
                            "disable_expire": { "type": "boolean" },
                            "reverse_mapping": { "type": "boolean" },
                            "fake_ip": { "type": "boolean" },
                            "listen_port": { "type": ["integer", "null"], "minimum": 1, "maximum": 65535 }
                        },
                        "additionalProperties": false
                    },
                    "tls": {
                        "type": "object",
                        "properties": {
                            "fingerprint": { "type": ["string", "null"] },
                            "fragment": { "type": "boolean" },
                            "mixedcase_sni": { "type": "boolean" }
                        },
                        "additionalProperties": false
                    },
                    "tun": {
                        "type": "object",
                        "properties": {
                            "ipv4": { "type": "string" },
                            "ipv6": { "type": ["string", "null"] },
                            "stack": { "type": "string", "enum": ["system", "gvisor", "mixed"] },
                            "mtu": { "type": "integer", "minimum": 576, "maximum": 65535 },
                            "strict": { "type": "boolean" },
                            "auto_redirect": { "type": "boolean" },
                            "bypass_private": { "type": "boolean" },
                            "bypass_direct": { "type": "boolean" }
                        },
                        "additionalProperties": false
                    }
                },
                "additionalProperties": false
            }),
            false,
            false
        ),
        tool_def(
            "backups_list",
            "List authenticated encrypted database backup snapshots (timestamps and byte sizes).",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            true,
            false
        ),
        tool_def(
            "backup_create",
            "Create a new authenticated backup snapshot before making routing or settings changes. Requires --mode full and an idle VPN session.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            false,
            false
        ),
        tool_def(
            "connection_control",
            "Control the active VPN connection: 'connect' (with profile_id), 'disconnect', or 'switch_profile'. Requires --mode full.",
            json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["connect", "disconnect", "switch_profile"] },
                    "profile_id": { "type": "integer", "minimum": 0 },
                    "route_id": { "type": "integer", "minimum": 0 },
                    "system_proxy": { "type": "boolean", "default": false },
                    "tun": { "type": "boolean", "default": false },
                    "system_dns": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }),
            false,
            false
        ),
        // --- Themes & UI Appearance (8) ---
        tool_def(
            "themes_list",
            "List all 14 built-in themes (including pure monochrome 'obsidian-mono' and 'alabaster-mono') and all custom themes in <ui_dir>/themes/*.json along with the currently active theme and UI preferences.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            true,
            false
        ),
        tool_def(
            "theme_schema",
            "Get the complete theme token specification (24 colors tokens matching rust-ui CustomThemeFile v1), UI customization options (density, corner_style, font_scale), and WCAG 2.1 contrast rules.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            true,
            false
        ),
        tool_def(
            "theme_get",
            "Inspect the full hex color palette and WCAG 2.1 contrast report of any built-in or custom theme by ID (or 'custom:<id>').",
            json!({
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string", "minLength": 1, "maxLength": 64 }
                },
                "additionalProperties": false
            }),
            true,
            false
        ),
        tool_def(
            "theme_save",
            "Create or update a custom theme in <ui_dir>/themes/<id>.json (schema v1 compatible with rust-ui), inheriting omitted tokens from 'inherit_from' (or 'base' theme ID, e.g. 'obsidian-mono'), computing a full WCAG 2.1 contrast report, and optionally activating it immediately in ui.json for live UI hot-reload.",
            json!({
                "type": "object",
                "required": ["id", "name"],
                "properties": {
                    "id": { "type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,47}$" },
                    "name": { "type": "string", "minLength": 1, "maxLength": 64 },
                    "name_ru": { "type": "string", "minLength": 1, "maxLength": 64 },
                    "description": { "type": "string", "maxLength": 256 },
                    "author": { "type": "string", "maxLength": 64 },
                    "base": { "type": "string", "maxLength": 64, "description": "'light', 'dark', or a built-in/custom theme ID to inherit from (e.g. 'obsidian-mono')." },
                    "mode": { "type": "string", "enum": ["light", "dark"], "description": "Optional alias for base mode ('light' or 'dark')." },
                    "inherit_from": { "type": "string", "maxLength": 64, "description": "Optional built-in or custom theme ID to inherit omitted color tokens from." },
                    "colors": palette_input_schema(),
                    "palette": palette_input_schema(),
                    "density": { "type": "string", "enum": ["compact", "standard", "comfortable"] },
                    "corner_style": { "type": "string", "enum": ["sharp", "apple", "soft"] },
                    "font_scale": { "type": "integer", "minimum": 85, "maximum": 130 },
                    "apply": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }),
            false,
            false
        ),
        tool_def(
            "theme_delete",
            "Delete a custom theme <ui_dir>/themes/<id>.json. If it was active in ui.json, safely reverts theme_preset back to 'system'.",
            json!({
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string", "pattern": "^[a-z0-9][a-z0-9_-]{0,47}$" }
                },
                "additionalProperties": false
            }),
            false,
            true
        ),
        tool_def(
            "theme_apply",
            "Switch the active theme ('system', any built-in ID, or 'custom:<id>') and optionally adjust accent_override, density, font_scale, corner_style, compact_sidebar, show_speed_graph, and lang in ui.json for instant live hot-reload.",
            json!({
                "type": "object",
                "properties": {
                    "theme_preset": { "type": "string" },
                    "accent_override": { "type": ["string", "null"] },
                    "density": { "type": "string", "enum": ["compact", "standard", "comfortable"] },
                    "font_scale": { "type": "integer", "minimum": 85, "maximum": 130 },
                    "corner_style": { "type": "string", "enum": ["sharp", "apple", "soft"] },
                    "compact_sidebar": { "type": "boolean" },
                    "show_speed_graph": { "type": "boolean" },
                    "lang": { "type": "string", "enum": ["ru", "en"] }
                },
                "additionalProperties": false
            }),
            false,
            false
        ),
        tool_def(
            "ui_prefs_get",
            "Read current desktop UI appearance and behavior preferences from <ui_dir>/ui.json.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
            true,
            false
        ),
        tool_def(
            "ui_prefs_update",
            "Validate and atomically update allowed preferences in <ui_dir>/ui.json while preserving all unknown/UI-managed fields.",
            json!({
                "type": "object",
                "properties": {
                    "lang": { "type": "string", "enum": ["ru", "en"] },
                    "theme": { "type": "string", "enum": ["system", "light", "dark"] },
                    "theme_preset": { "type": "string" },
                    "accent_override": { "type": ["string", "null"] },
                    "density": { "type": "string", "enum": ["compact", "standard", "comfortable"] },
                    "font_scale": { "type": "integer", "minimum": 85, "maximum": 130 },
                    "corner_style": { "type": "string", "enum": ["sharp", "apple", "soft"] },
                    "compact_sidebar": { "type": "boolean" },
                    "show_speed_graph": { "type": "boolean" },
                    "reduce_motion": { "type": "boolean" },
                    "close_to_tray": { "type": "boolean" },
                    "hotkeys": { "type": "boolean" },
                    "clipboard_timeout": { "type": "boolean" },
                    "remember_selection": { "type": "boolean" },
                    "log_limit": { "type": "integer", "minimum": 200, "maximum": 10000 }
                },
                "additionalProperties": false
            }),
            false,
            false
        ),
    ])
}

fn palette_input_schema() -> Value {
    let mut props = Map::new();
    for key in [
        "canvas",
        "rail",
        "panel",
        "field",
        "line",
        "outline",
        "text",
        "subtle",
        "tint",
        "primary",
        "on_primary",
        "hovered",
        "pressed",
        "selected",
        "positive",
        "positive_bg",
        "warning",
        "error",
        "danger",
        "up",
        "down",
        "track",
        "knob",
    ] {
        props.insert(key.into(), json!({ "type": "string" }));
    }
    props.insert(
        "shadow_alpha".into(),
        json!({ "type": "integer", "minimum": 0, "maximum": 255 }),
    );
    json!({
        "type": "object",
        "properties": props,
        "additionalProperties": false
    })
}

fn tool_def(
    name: &str,
    description: &str,
    input_schema: Value,
    read_only: bool,
    destructive: bool,
) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input_schema,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive
        }
    })
}

pub fn execute_tool(
    name: &str,
    args: &Value,
    mode: AccessMode,
    core: &mut CoreBridge,
    themes: &ThemeStore,
) -> Result<Value, ToolError> {
    let args = args.as_object().cloned().unwrap_or_default();

    let result = match name {
        // Diagnostics
        "status_get" => handle_status_get(core),
        "diagnostics_snapshot" => handle_diagnostics_snapshot(core, themes, mode),
        "logs_tail" => handle_logs_tail(&args, core),
        "route_explain" => handle_route_explain(&args, core),
        "traffic_stats" => handle_traffic_stats(&args, core),
        "profile_test" => handle_profile_test(&args, core),
        "config_validate" => handle_config_validate(&args, core),

        // Control
        "groups_list" => handle_groups_list(core),
        "profiles_list" => handle_profiles_list(&args, core),
        "routes_list" => handle_routes_list(&args, core),
        "exceptions_list" => handle_exceptions_list(&args, core),
        "exception_add" => {
            require_core_write(mode, name)?;
            handle_exceptions_mutate(&args, core, false)
        }
        "exception_remove" => {
            require_core_write(mode, name)?;
            handle_exceptions_mutate(&args, core, true)
        }
        "settings_get" => handle_settings_get(core),
        "settings_update" => {
            require_core_write(mode, name)?;
            handle_settings_update(&args, core)
        }
        "backups_list" => handle_backups_list(core),
        "backup_create" => {
            require_core_write(mode, name)?;
            handle_backup_create(core)
        }
        "connection_control" => {
            require_core_write(mode, name)?;
            handle_connection_control(&args, core)
        }

        // Themes & UI Appearance
        "themes_list" => handle_themes_list(themes),
        "theme_schema" => Ok(theme_schema_json()),
        "theme_get" => handle_theme_get(&args, themes),
        "theme_save" => {
            require_theme_write(mode, name)?;
            handle_theme_save(&args, themes)
        }
        "theme_delete" => {
            require_theme_write(mode, name)?;
            handle_theme_delete(&args, themes)
        }
        "theme_apply" => {
            require_theme_write(mode, name)?;
            handle_theme_apply(&args, themes)
        }
        "ui_prefs_get" => handle_ui_prefs_get(themes),
        "ui_prefs_update" => {
            require_theme_write(mode, name)?;
            handle_ui_prefs_update(&args, themes)
        }

        _ => Err(ToolError::invalid(format!("Unknown tool: {name}"))),
    };

    // Final defense-in-depth pass: ensure no sensitive keys/patterns leak out.
    result.map(|v| redact_value(&v))
}

fn require_core_write(mode: AccessMode, tool: &str) -> Result<(), ToolError> {
    if mode.allows_core_write() {
        Ok(())
    } else {
        Err(ToolError::denied(
            format!(
                "Tool '{tool}' requires --mode full (current mode: '{}').",
                mode.as_str()
            ),
            "Restart throne-mcp without --read-only (or pass --mode full) to permit core state mutations.",
        ))
    }
}

fn require_theme_write(mode: AccessMode, tool: &str) -> Result<(), ToolError> {
    if mode.allows_theme_write() {
        Ok(())
    } else {
        Err(ToolError::denied(
            format!("Tool '{tool}' is disabled in '{}' mode.", mode.as_str()),
            "Restart throne-mcp with --mode themes (or --read-only --allow-themes, or --mode full) to modify UI themes and preferences.",
        ))
    }
}

fn handle_status_get(core: &mut CoreBridge) -> Result<Value, ToolError> {
    let Reply::Status(runtime) = core
        .call(Command::Status {})
        .map_err(ToolError::from_bridge)?
    else {
        return Err(ToolError::invalid("unexpected reply to status"));
    };
    let phase = if runtime.recovery_pending {
        "recovery_required"
    } else if runtime.profile_id.is_some() {
        "connected"
    } else {
        "disconnected"
    };
    Ok(json!({
        "phase": phase,
        "runtime": runtime,
        "capabilities": core.capabilities(),
        "mcp_version": env!("CARGO_PKG_VERSION"),
        "ipc_version": throne_ipc::VERSION,
    }))
}

pub fn build_diagnostics_snapshot(
    core: &mut CoreBridge,
    themes: &ThemeStore,
    mode: AccessMode,
) -> Value {
    let ui_prefs = themes.read_ui_prefs().ok();
    let custom_theme_count = themes.list_custom().map(|v| v.len()).unwrap_or(0);
    let mut snapshot = json!({
        "mcp_version": env!("CARGO_PKG_VERSION"),
        "ipc_version": throne_ipc::VERSION,
        "access_mode": mode.as_str(),
        "paths": {
            "ui_dir": themes.ui_dir().display().to_string(),
            "core_exe": core.config().core_exe.as_ref().map(|p| p.display().to_string()),
            "data_dir": core.config().data_dir.as_ref().map(|p| p.display().to_string()),
            "engine_dir": core.config().engine_dir.as_ref().map(|p| p.display().to_string()),
        },
        "ui": {
            "active_theme_preset": ui_prefs.as_ref().and_then(|p| p.get("theme_preset")).cloned(),
            "builtin_theme_count": builtin_themes().len(),
            "custom_theme_count": custom_theme_count,
        },
    });

    match core.call(Command::Status {}) {
        Ok(Reply::Status(runtime)) => {
            let settings = match core.call(Command::Settings {}) {
                Ok(Reply::Settings(s)) => Some(redact_settings(&s)),
                _ => None,
            };
            let stats = match core.call(Command::Stats {}) {
                Ok(Reply::Stats(st)) => Some(st),
                _ => None,
            };
            let groups = match core.call(Command::Groups {}) {
                Ok(Reply::Groups(g)) => g,
                _ => Vec::new(),
            };
            let profile_count: u64 = groups.iter().map(|g| u64::from(g.count)).sum();
            let route_count = match core.call(Command::Routes {}) {
                Ok(Reply::Routes(r)) => r.len(),
                _ => 0,
            };
            let backup_count = match core.call(Command::Backups {}) {
                Ok(Reply::Backups(b)) => b.len(),
                _ => 0,
            };
            core.drain_events();
            let recent_issues: Vec<_> = core
                .recent_logs(25, None, None)
                .into_iter()
                .filter(|l| matches!(l.level, throne_ipc::Level::Warn | throne_ipc::Level::Error))
                .collect();

            snapshot["core"] = json!({
                "connected": true,
                "capabilities": core.capabilities(),
                "status": runtime,
                "settings": settings,
                "stats": stats,
                "counts": {
                    "groups": groups.len(),
                    "profiles": profile_count,
                    "routes": route_count,
                    "backups": backup_count,
                },
                "recent_warnings_and_errors": recent_issues,
            });
        }
        Ok(_) => {
            snapshot["core"] = json!({
                "connected": false,
                "error": "unexpected_reply",
            });
        }
        Err(err) => {
            snapshot["core"] = json!({
                "connected": false,
                "error": err.code,
                "message": err.message,
                "hint": err.hint,
            });
        }
    }
    redact_value(&snapshot)
}

fn handle_diagnostics_snapshot(
    core: &mut CoreBridge,
    themes: &ThemeStore,
    mode: AccessMode,
) -> Result<Value, ToolError> {
    Ok(build_diagnostics_snapshot(core, themes, mode))
}

fn handle_logs_tail(args: &Map<String, Value>, core: &mut CoreBridge) -> Result<Value, ToolError> {
    core.drain_events();
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(50)
        .clamp(1, 500) as usize;
    let level = args.get("level").and_then(Value::as_str);
    let query = args.get("query").and_then(Value::as_str);
    let entries = core.recent_logs(limit, level, query);
    Ok(json!({
        "connected": core.is_connected(),
        "count": entries.len(),
        "entries": entries,
    }))
}

fn default_route_id(core: &mut CoreBridge) -> Result<i64, ToolError> {
    let Reply::Routes(routes) = core
        .call(Command::Routes {})
        .map_err(ToolError::from_bridge)?
    else {
        return Err(ToolError::invalid("unexpected reply to routes"));
    };
    routes
        .first()
        .map(|r| r.id)
        .ok_or_else(|| ToolError::invalid("no routes configured"))
}

fn handle_route_explain(
    args: &Map<String, Value>,
    core: &mut CoreBridge,
) -> Result<Value, ToolError> {
    let route_id = match args.get("route_id").and_then(Value::as_i64) {
        Some(id) => id,
        None => default_route_id(core)?,
    };
    let ip = match args.get("ip").and_then(Value::as_str) {
        Some(s) => Some(
            s.parse::<IpAddr>()
                .map_err(|_| ToolError::invalid(format!("invalid IP address: {s}")))?,
        ),
        None => None,
    };
    let port = match args.get("port").and_then(Value::as_u64) {
        Some(p) if (1..=65535).contains(&p) => Some(p as u16),
        Some(_) => return Err(ToolError::invalid("port must be in 1..=65535")),
        None => None,
    };
    let probe = Probe {
        domain: args.get("domain").and_then(Value::as_str).map(String::from),
        ip,
        port,
        process_name: args
            .get("process")
            .and_then(Value::as_str)
            .map(String::from),
        network: args
            .get("network")
            .and_then(Value::as_str)
            .map(String::from),
        protocol: args
            .get("protocol")
            .and_then(Value::as_str)
            .map(String::from),
        ..Probe::default()
    };
    let Reply::Decision(decision) = core
        .call(Command::Explain {
            route_id,
            probe: Box::new(probe.clone()),
        })
        .map_err(ToolError::from_bridge)?
    else {
        return Err(ToolError::invalid("unexpected reply to explain"));
    };
    Ok(json!({
        "route_id": route_id,
        "probe": probe,
        "decision": decision,
    }))
}

fn handle_traffic_stats(
    args: &Map<String, Value>,
    core: &mut CoreBridge,
) -> Result<Value, ToolError> {
    let scope = match args
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or("profiles")
    {
        "profiles" => TrafficScope::Profiles,
        "apps" => TrafficScope::Apps,
        other => return Err(ToolError::invalid(format!("invalid scope: {other}"))),
    };
    let from = args.get("from").and_then(Value::as_i64).unwrap_or(0);
    let until = args
        .get("until")
        .and_then(Value::as_i64)
        .unwrap_or(i64::MAX);
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as u32;
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(50)
        .clamp(1, 200) as u16;

    let Reply::Stats(live) = core
        .call(Command::Stats {})
        .map_err(ToolError::from_bridge)?
    else {
        return Err(ToolError::invalid("unexpected reply to stats"));
    };
    let Reply::Traffic(page) = core
        .call(Command::Traffic {
            scope,
            from,
            until,
            offset,
            limit,
        })
        .map_err(ToolError::from_bridge)?
    else {
        return Err(ToolError::invalid("unexpected reply to traffic"));
    };

    Ok(json!({
        "live": live,
        "scope": scope,
        "rows": page.rows,
        "has_more": page.has_more,
    }))
}

fn handle_profile_test(
    args: &Map<String, Value>,
    core: &mut CoreBridge,
) -> Result<Value, ToolError> {
    let mut out = Map::new();
    if let Some(sel_id) = args.get("selector_profile_id").and_then(Value::as_i64) {
        let Reply::SelectorPlan(plan) = core
            .call(Command::SelectorPlan { profile_id: sel_id })
            .map_err(ToolError::from_bridge)?
        else {
            return Err(ToolError::invalid("unexpected reply to selector_plan"));
        };
        out.insert("selector_plan".into(), json!(plan));
    }

    if let Some(ids_val) = args.get("ids").and_then(Value::as_array) {
        if ids_val.is_empty() || ids_val.len() > 32 {
            return Err(ToolError::invalid(
                "ids must contain between 1 and 32 profile IDs",
            ));
        }
        let mut ids = Vec::with_capacity(ids_val.len());
        for v in ids_val {
            let id = v.as_i64().filter(|&id| id >= 0).ok_or_else(|| {
                ToolError::invalid("each profile id must be a non-negative integer")
            })?;
            ids.push(id);
        }
        let kind = match args.get("kind").and_then(Value::as_str).unwrap_or("tcp") {
            "tcp" => TestKind::Tcp,
            "url" => TestKind::Url,
            other => {
                return Err(ToolError::invalid(format!(
                    "unsupported test kind: {other}"
                )));
            }
        };
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(15)
            .clamp(2, 45);

        let Reply::Job(job_id) = core
            .call(Command::Test {
                ids,
                kind,
                url: None,
            })
            .map_err(ToolError::from_bridge)?
        else {
            return Err(ToolError::invalid("unexpected reply to test"));
        };
        let (results, error) = core
            .wait_test_job(job_id, Duration::from_secs(timeout_secs))
            .map_err(ToolError::from_bridge)?;
        out.insert("job_id".into(), json!(job_id));
        out.insert("kind".into(), json!(kind));
        out.insert("results".into(), json!(results));
        out.insert("error".into(), json!(error));
    } else if !out.contains_key("selector_plan") {
        return Err(ToolError::invalid(
            "provide either 'ids' (profile IDs to test) or 'selector_profile_id'",
        ));
    }

    Ok(Value::Object(out))
}

fn handle_config_validate(
    args: &Map<String, Value>,
    core: &mut CoreBridge,
) -> Result<Value, ToolError> {
    let profile_id = args
        .get("profile_id")
        .and_then(Value::as_i64)
        .filter(|&id| id >= 0)
        .ok_or_else(|| ToolError::invalid("profile_id is required and must be >= 0"))?;
    let start = Start {
        profile_id,
        route_id: args.get("route_id").and_then(Value::as_i64),
        system_proxy: args
            .get("system_proxy")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        tun: args.get("tun").and_then(Value::as_bool).unwrap_or(false),
        system_dns: args
            .get("system_dns")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    };
    match core.call(Command::Validate {
        start: start.clone(),
    }) {
        Ok(Reply::Ok) => Ok(json!({
            "valid": true,
            "start": start,
        })),
        Ok(_) => Err(ToolError::invalid("unexpected reply to validate")),
        Err(e) => Ok(json!({
            "valid": false,
            "start": start,
            "error": e.code,
            "message": e.message,
            "hint": e.hint,
        })),
    }
}

fn handle_groups_list(core: &mut CoreBridge) -> Result<Value, ToolError> {
    let Reply::Groups(groups) = core
        .call(Command::Groups {})
        .map_err(ToolError::from_bridge)?
    else {
        return Err(ToolError::invalid("unexpected reply to groups"));
    };
    let items: Vec<Value> = groups.iter().map(redact_group_info).collect();
    Ok(json!({
        "count": items.len(),
        "groups": items,
    }))
}

fn handle_profiles_list(
    args: &Map<String, Value>,
    core: &mut CoreBridge,
) -> Result<Value, ToolError> {
    let search = args
        .get("search")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase);
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as u32;
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(50)
        .clamp(1, 200) as u16;

    let group_ids: Vec<i64> = if let Some(gid) = args.get("group_id").and_then(Value::as_i64) {
        vec![gid]
    } else {
        let Reply::Groups(groups) = core
            .call(Command::Groups {})
            .map_err(ToolError::from_bridge)?
        else {
            return Err(ToolError::invalid("unexpected reply to groups"));
        };
        groups.into_iter().map(|g| g.id).collect()
    };

    let mut all = Vec::new();
    for gid in group_ids {
        let Reply::Profiles(profiles) = core
            .call(Command::Profiles {
                group_id: gid,
                offset: if search.is_some() { 0 } else { offset },
                limit: if search.is_some() { 200 } else { limit },
            })
            .map_err(ToolError::from_bridge)?
        else {
            return Err(ToolError::invalid("unexpected reply to profiles"));
        };
        for p in profiles {
            if let Some(ref q) = search {
                let name_match = p.name.to_ascii_lowercase().contains(q);
                let host_match = p
                    .server
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(q));
                let kind_match = p.kind.as_str().contains(q);
                if !name_match && !host_match && !kind_match {
                    continue;
                }
            }
            all.push(redact_profile_info(&p));
        }
    }

    let sliced: Vec<Value> = if search.is_some() {
        all.into_iter()
            .skip(offset as usize)
            .take(limit as usize)
            .collect()
    } else {
        all.into_iter().take(limit as usize).collect()
    };

    Ok(json!({
        "count": sliced.len(),
        "profiles": sliced,
    }))
}

fn handle_routes_list(
    args: &Map<String, Value>,
    core: &mut CoreBridge,
) -> Result<Value, ToolError> {
    let include_rules = args
        .get("include_rules")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let Reply::Routes(routes) = core
        .call(Command::Routes {})
        .map_err(ToolError::from_bridge)?
    else {
        return Err(ToolError::invalid("unexpected reply to routes"));
    };
    if !include_rules {
        return Ok(json!({
            "count": routes.len(),
            "routes": routes,
        }));
    }
    let mut detailed = Vec::with_capacity(routes.len());
    for info in &routes {
        let Reply::Route(route) = core
            .call(Command::GetRoute { id: info.id })
            .map_err(ToolError::from_bridge)?
        else {
            return Err(ToolError::invalid("unexpected reply to get_route"));
        };
        detailed.push(redact_route(info.id, &route));
    }
    Ok(json!({
        "count": detailed.len(),
        "routes": detailed,
    }))
}

fn extract_exceptions(route: &Route) -> Vec<Value> {
    let mut items = Vec::new();
    for (idx, rule) in route.rules.iter().enumerate() {
        if rule.action != Action::Route || rule.outbound != Some(Target::DIRECT) || rule.invert {
            continue;
        }
        let mut entries = Vec::new();
        for d in &rule.domain {
            entries.push(format!("domain:{d}"));
        }
        for d in &rule.domain_suffix {
            entries.push(format!("suffix:{d}"));
        }
        for d in &rule.domain_keyword {
            entries.push(format!("keyword:{d}"));
        }
        for d in &rule.domain_regex {
            entries.push(format!("regex:{d}"));
        }
        for cidr in &rule.ip_cidr {
            entries.push(format!("ip:{cidr}"));
        }
        for p in &rule.process_name {
            entries.push(format!("process_name:{p}"));
        }
        for p in &rule.process_path {
            entries.push(format!("process_path:{p}"));
        }
        for rs in &rule.rule_set {
            entries.push(format!("ruleset:{rs}"));
        }
        if !entries.is_empty() {
            items.push(json!({
                "rule_index": idx,
                "name": rule.name,
                "kind": rule.kind,
                "entries": entries,
            }));
        }
    }
    items
}

fn handle_exceptions_list(
    args: &Map<String, Value>,
    core: &mut CoreBridge,
) -> Result<Value, ToolError> {
    let target_ids: Vec<i64> = if let Some(id) = args.get("route_id").and_then(Value::as_i64) {
        vec![id]
    } else {
        let Reply::Routes(routes) = core
            .call(Command::Routes {})
            .map_err(ToolError::from_bridge)?
        else {
            return Err(ToolError::invalid("unexpected reply to routes"));
        };
        routes.into_iter().map(|r| r.id).collect()
    };

    let mut per_route = Vec::with_capacity(target_ids.len());
    for id in target_ids {
        let Reply::Route(route) = core
            .call(Command::GetRoute { id })
            .map_err(ToolError::from_bridge)?
        else {
            return Err(ToolError::invalid("unexpected reply to get_route"));
        };
        let exceptions = extract_exceptions(&route);
        per_route.push(json!({
            "route_id": id,
            "route_name": route.name,
            "prevent_modifications": route.prevent_modifications,
            "exceptions": exceptions,
        }));
    }
    Ok(json!({ "routes": per_route }))
}

fn handle_exceptions_mutate(
    args: &Map<String, Value>,
    core: &mut CoreBridge,
    remove: bool,
) -> Result<Value, ToolError> {
    let entries_arr = args
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| ToolError::invalid("entries array is required"))?;
    if entries_arr.is_empty() || entries_arr.len() > 64 {
        return Err(ToolError::invalid("entries must have 1..=64 items"));
    }
    let mut entries = Vec::with_capacity(entries_arr.len());
    for v in entries_arr {
        let s = v
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolError::invalid("each entry must be a non-empty string"))?;
        entries.push(s.to_string());
    }

    let route_ids: Vec<i64> = if let Some(ids) = args.get("route_ids").and_then(Value::as_array) {
        let mut out = Vec::with_capacity(ids.len());
        for v in ids {
            let id = v.as_i64().filter(|&n| n >= 0).ok_or_else(|| {
                ToolError::invalid("route_ids must contain non-negative integers")
            })?;
            out.push(id);
        }
        out
    } else if let Some(id) = args.get("route_id").and_then(Value::as_i64) {
        vec![id]
    } else {
        vec![default_route_id(core)?]
    };

    core.call(Command::Exceptions {
        route_ids: route_ids.clone(),
        entries: entries.clone(),
        remove,
    })
    .map_err(ToolError::from_bridge)?;

    Ok(json!({
        "ok": true,
        "action": if remove { "removed" } else { "added" },
        "route_ids": route_ids,
        "entries": entries,
    }))
}

fn handle_settings_get(core: &mut CoreBridge) -> Result<Value, ToolError> {
    let Reply::Settings(settings) = core
        .call(Command::Settings {})
        .map_err(ToolError::from_bridge)?
    else {
        return Err(ToolError::invalid("unexpected reply to settings"));
    };
    Ok(redact_settings(&settings))
}

fn handle_settings_update(
    args: &Map<String, Value>,
    core: &mut CoreBridge,
) -> Result<Value, ToolError> {
    let Reply::Settings(mut settings) = core
        .call(Command::Settings {})
        .map_err(ToolError::from_bridge)?
    else {
        return Err(ToolError::invalid("unexpected reply to settings"));
    };

    if let Some(v) = args.get("mixed_enabled").and_then(Value::as_bool) {
        settings.mixed_enabled = v;
    }
    if let Some(v) = args.get("mixed_port").and_then(Value::as_u64) {
        settings.mixed_port = u16::try_from(v)
            .map_err(|_| ToolError::invalid("mixed_port out of range (0..=65535)"))?;
    }
    if let Some(v) = args.get("stats").and_then(Value::as_bool) {
        settings.stats = v;
    }
    if let Some(v) = args.get("retention_days").and_then(Value::as_u64) {
        settings.retention_days =
            u16::try_from(v).map_err(|_| ToolError::invalid("retention_days out of range"))?;
    }
    if let Some(v) = args.get("refresh_minutes").and_then(Value::as_u64) {
        settings.refresh_minutes =
            u32::try_from(v).map_err(|_| ToolError::invalid("refresh_minutes out of range"))?;
    }
    if let Some(v) = args.get("route_refresh_minutes").and_then(Value::as_u64) {
        settings.route_refresh_minutes = u32::try_from(v)
            .map_err(|_| ToolError::invalid("route_refresh_minutes out of range"))?;
    }
    if let Some(v) = args.get("test_timeout_ms").and_then(Value::as_u64) {
        settings.test_timeout_ms =
            u32::try_from(v).map_err(|_| ToolError::invalid("test_timeout_ms out of range"))?;
    }
    if let Some(v) = args.get("test_concurrency").and_then(Value::as_u64) {
        settings.test_concurrency =
            u8::try_from(v).map_err(|_| ToolError::invalid("test_concurrency out of range"))?;
    }
    if let Some(v) = args.get("test_url").and_then(Value::as_str) {
        settings.test_url = v.to_string();
    }
    if let Some(v) = args.get("mozilla_certs").and_then(Value::as_bool) {
        settings.mozilla_certs = v;
    }
    if let Some(arr) = args.get("bypass").and_then(Value::as_array) {
        let mut list = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| ToolError::invalid("bypass entries must be strings"))?;
            list.push(s.to_string());
        }
        settings.bypass = list;
    }
    if let Some(dns) = args.get("dns").and_then(Value::as_object) {
        if let Some(v) = dns.get("direct").and_then(Value::as_str) {
            settings.dns.direct = v.to_string();
        }
        if let Some(v) = dns.get("remote").and_then(Value::as_str) {
            settings.dns.remote = v.to_string();
        }
        if let Some(v) = dns.get("final_server").and_then(Value::as_str) {
            settings.dns.final_server = match v {
                "direct" => DnsFinal::Direct,
                "remote" => DnsFinal::Remote,
                _ => {
                    return Err(ToolError::invalid(
                        "dns.final_server must be 'direct' or 'remote'",
                    ));
                }
            };
        }
        if let Some(v) = dns.get("route_rules").and_then(Value::as_bool) {
            settings.dns.route_rules = v;
        }
        if let Some(v) = dns.get("strategy").and_then(Value::as_str) {
            settings.dns.strategy = match v {
                "auto" => DnsStrategy::Auto,
                "prefer_ipv4" => DnsStrategy::PreferIpv4,
                "prefer_ipv6" => DnsStrategy::PreferIpv6,
                "ipv4_only" => DnsStrategy::Ipv4Only,
                "ipv6_only" => DnsStrategy::Ipv6Only,
                _ => return Err(ToolError::invalid("invalid dns.strategy")),
            };
        }
        if let Some(v) = dns.get("cache_capacity").and_then(Value::as_u64) {
            settings.dns.cache_capacity = u32::try_from(v)
                .map_err(|_| ToolError::invalid("dns.cache_capacity out of range"))?;
        }
        if let Some(v) = dns.get("disable_expire").and_then(Value::as_bool) {
            settings.dns.disable_expire = v;
        }
        if let Some(v) = dns.get("reverse_mapping").and_then(Value::as_bool) {
            settings.dns.reverse_mapping = v;
        }
        if let Some(v) = dns.get("fake_ip").and_then(Value::as_bool) {
            settings.dns.fake_ip = v;
        }
        if let Some(val) = dns.get("listen_port") {
            settings.dns.listen_port = if val.is_null() {
                None
            } else {
                let p = val
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|&n| n >= 1)
                    .ok_or_else(|| {
                        ToolError::invalid("dns.listen_port must be 1..=65535 or null")
                    })?;
                Some(p)
            };
        }
    }
    if let Some(tls) = args.get("tls").and_then(Value::as_object) {
        if let Some(val) = tls.get("fingerprint") {
            settings.tls.fingerprint = if val.is_null() {
                None
            } else {
                Some(
                    val.as_str()
                        .ok_or_else(|| {
                            ToolError::invalid("tls.fingerprint must be string or null")
                        })?
                        .to_string(),
                )
            };
        }
        if let Some(v) = tls.get("fragment").and_then(Value::as_bool) {
            settings.tls.fragment = v;
        }
        if let Some(v) = tls.get("mixedcase_sni").and_then(Value::as_bool) {
            settings.tls.mixedcase_sni = v;
        }
    }
    if let Some(tun) = args.get("tun").and_then(Value::as_object) {
        if let Some(v) = tun.get("ipv4").and_then(Value::as_str) {
            settings.tun.ipv4 = v.to_string();
        }
        if let Some(val) = tun.get("ipv6") {
            settings.tun.ipv6 = if val.is_null() {
                None
            } else {
                Some(
                    val.as_str()
                        .ok_or_else(|| ToolError::invalid("tun.ipv6 must be string or null"))?
                        .to_string(),
                )
            };
        }
        if let Some(v) = tun.get("stack").and_then(Value::as_str) {
            settings.tun.stack = match v {
                "system" => Stack::System,
                "gvisor" => Stack::Gvisor,
                "mixed" => Stack::Mixed,
                _ => return Err(ToolError::invalid("invalid tun.stack")),
            };
        }
        if let Some(v) = tun.get("mtu").and_then(Value::as_u64) {
            settings.tun.mtu =
                u16::try_from(v).map_err(|_| ToolError::invalid("tun.mtu out of range"))?;
        }
        if let Some(v) = tun.get("strict").and_then(Value::as_bool) {
            settings.tun.strict = v;
        }
        if let Some(v) = tun.get("auto_redirect").and_then(Value::as_bool) {
            settings.tun.auto_redirect = v;
        }
        if let Some(v) = tun.get("bypass_private").and_then(Value::as_bool) {
            settings.tun.bypass_private = v;
        }
        if let Some(v) = tun.get("bypass_direct").and_then(Value::as_bool) {
            settings.tun.bypass_direct = v;
        }
    }

    let updated = settings.clone();
    core.call(Command::SetSettings { settings })
        .map_err(ToolError::from_bridge)?;
    Ok(json!({
        "ok": true,
        "settings": redact_settings(&updated),
    }))
}

fn handle_backups_list(core: &mut CoreBridge) -> Result<Value, ToolError> {
    let Reply::Backups(backups) = core
        .call(Command::Backups {})
        .map_err(ToolError::from_bridge)?
    else {
        return Err(ToolError::invalid("unexpected reply to backups"));
    };
    Ok(json!({
        "count": backups.len(),
        "backups": backups,
    }))
}

fn handle_backup_create(core: &mut CoreBridge) -> Result<Value, ToolError> {
    let Reply::Backup(info) = core
        .call(Command::Backup {})
        .map_err(ToolError::from_bridge)?
    else {
        return Err(ToolError::invalid("unexpected reply to backup"));
    };
    Ok(json!({
        "ok": true,
        "backup": info,
    }))
}

fn handle_connection_control(
    args: &Map<String, Value>,
    core: &mut CoreBridge,
) -> Result<Value, ToolError> {
    let action = args.get("action").and_then(Value::as_str).ok_or_else(|| {
        ToolError::invalid("action is required ('connect', 'disconnect', or 'switch_profile')")
    })?;

    match action {
        "disconnect" => {
            let Reply::Status(runtime) = core
                .call(Command::Stop {})
                .map_err(ToolError::from_bridge)?
            else {
                return Err(ToolError::invalid("unexpected reply to stop"));
            };
            Ok(json!({
                "ok": true,
                "action": "disconnect",
                "runtime": runtime,
            }))
        }
        "connect" | "switch_profile" => {
            let profile_id = args
                .get("profile_id")
                .and_then(Value::as_i64)
                .filter(|&id| id >= 0)
                .ok_or_else(|| {
                    ToolError::invalid("profile_id is required for connect/switch_profile")
                })?;
            let start = Start {
                profile_id,
                route_id: args.get("route_id").and_then(Value::as_i64),
                system_proxy: args
                    .get("system_proxy")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                tun: args.get("tun").and_then(Value::as_bool).unwrap_or(false),
                system_dns: args
                    .get("system_dns")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            };
            if action == "switch_profile" {
                let _ = core.call(Command::Stop {});
            }
            let Reply::Status(runtime) = core
                .call(Command::Start { start })
                .map_err(ToolError::from_bridge)?
            else {
                return Err(ToolError::invalid("unexpected reply to start"));
            };
            Ok(json!({
                "ok": true,
                "action": action,
                "runtime": runtime,
            }))
        }
        other => Err(ToolError::invalid(format!(
            "unknown connection action: {other}"
        ))),
    }
}

// --- Themes & UI Appearance handlers ---

pub fn build_themes_list(themes: &ThemeStore) -> Result<Value, ToolError> {
    let builtins = builtin_themes();
    let custom = themes
        .list_custom()
        .map_err(|e| ToolError::from_model(e, "list custom themes"))?;
    let prefs = themes
        .read_ui_prefs()
        .map_err(|e| ToolError::from_model(e, "read ui.json"))?;
    Ok(json!({
        "ui_dir": themes.ui_dir().display().to_string(),
        "active_theme_preset": prefs.get("theme_preset").cloned().unwrap_or_else(|| json!("system")),
        "builtin_count": builtins.len(),
        "custom_count": custom.len(),
        "builtin": builtins.iter().map(|t| json!({
            "id": t.id,
            "name": t.name,
            "name_ru": t.name_ru,
            "description": t.description,
            "base": t.base,
            "primary": t.colors.primary,
            "canvas": t.colors.canvas,
            "text": t.colors.text,
        })).collect::<Vec<_>>(),
        "custom": custom.iter().map(|t| json!({
            "id": t.id,
            "ref": format!("custom:{}", t.id),
            "name": t.name,
            "name_ru": t.name_ru,
            "description": t.description,
            "author": t.author,
            "base": t.base,
            "primary": t.colors.primary,
            "canvas": t.colors.canvas,
            "text": t.colors.text,
            "density": t.density,
            "corner_style": t.corner_style,
            "font_scale": t.font_scale,
        })).collect::<Vec<_>>(),
        "ui_prefs": prefs,
    }))
}

fn handle_themes_list(themes: &ThemeStore) -> Result<Value, ToolError> {
    build_themes_list(themes)
}

fn handle_theme_get(args: &Map<String, Value>, themes: &ThemeStore) -> Result<Value, ToolError> {
    let id = args
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| ToolError::invalid("id is required"))?;
    let (def, is_custom, report) = themes
        .get_theme(id)
        .map_err(|e| ToolError::from_model(e, "load theme"))?;
    Ok(json!({
        "is_custom": is_custom,
        "theme": def,
        "contrast_report": report,
    }))
}

fn handle_theme_save(args: &Map<String, Value>, themes: &ThemeStore) -> Result<Value, ToolError> {
    let id = args
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| ToolError::invalid("id is required"))?;
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| ToolError::invalid("name is required"))?;
    let name_ru = args
        .get("name_ru")
        .and_then(Value::as_str)
        .map(String::from);
    let description = args
        .get("description")
        .and_then(Value::as_str)
        .map(String::from);
    let author = args.get("author").and_then(Value::as_str).map(String::from);
    let explicit_mode = match args.get("mode") {
        Some(v) => match v.as_str() {
            Some("light") => Some(ThemeMode::Light),
            Some("dark") => Some(ThemeMode::Dark),
            _ => return Err(ToolError::invalid("mode must be 'light' or 'dark'")),
        },
        None => None,
    };
    let raw_base = args.get("base").and_then(Value::as_str);
    let explicit_inherit = args.get("inherit_from").and_then(Value::as_str);

    let (base, inherit_from) = match (explicit_mode, raw_base) {
        (Some(m), Some("light" | "dark")) | (Some(m), None) => (m, explicit_inherit),
        (Some(m), Some(preset_id)) => (m, explicit_inherit.or(Some(preset_id))),
        (None, Some("light")) => (ThemeMode::Light, explicit_inherit),
        (None, Some("dark")) => (ThemeMode::Dark, explicit_inherit),
        (None, Some(preset_id)) => {
            let (def, _, _) = themes
                .get_theme(preset_id)
                .map_err(|e| ToolError::from_model(e, "resolve base theme"))?;
            (def.base, explicit_inherit.or(Some(preset_id)))
        }
        (None, None) => {
            return Err(ToolError::invalid(
                "provide 'base' ('light', 'dark', or a theme ID) or 'mode' ('light' or 'dark')",
            ));
        }
    };

    let colors_val = args.get("colors");
    let palette_val = args.get("palette");
    if colors_val.is_some() && palette_val.is_some() {
        return Err(ToolError::invalid(
            "provide either 'colors' or 'palette', not both",
        ));
    }
    let overlay: PartialPalette = match colors_val.or(palette_val) {
        Some(v) => serde_json::from_value(v.clone())
            .map_err(|e| ToolError::invalid(format!("invalid colors: {e}")))?,
        None => PartialPalette::default(),
    };

    let density = match args.get("density") {
        Some(v) => Some(
            serde_json::from_value::<Density>(v.clone())
                .map_err(|_| ToolError::invalid("invalid density"))?,
        ),
        None => None,
    };
    let corner_style = match args.get("corner_style") {
        Some(v) => Some(
            serde_json::from_value::<CornerStyle>(v.clone())
                .map_err(|_| ToolError::invalid("invalid corner_style"))?,
        ),
        None => None,
    };
    let font_scale = match args.get("font_scale") {
        Some(v) => {
            let n = v
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .filter(|n| (85..=130).contains(n))
                .ok_or_else(|| ToolError::invalid("font_scale must be an integer in 85..=130"))?;
            Some(n)
        }
        None => None,
    };
    let apply = args.get("apply").and_then(Value::as_bool).unwrap_or(false);

    let (saved, report, path) = themes
        .save_custom(SaveThemeRequest {
            id,
            name,
            name_ru,
            description,
            author,
            base,
            inherit_from,
            colors: &overlay,
            density,
            corner_style,
            font_scale,
            apply,
        })
        .map_err(|e| ToolError::from_model(e, "save custom theme"))?;

    Ok(json!({
        "ok": true,
        "applied": apply,
        "theme_preset": format!("custom:{id}"),
        "file": path.display().to_string(),
        "theme": saved,
        "contrast_report": report,
    }))
}

fn handle_theme_delete(args: &Map<String, Value>, themes: &ThemeStore) -> Result<Value, ToolError> {
    let id = args
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| ToolError::invalid("id is required"))?;
    let reverted = themes
        .delete_custom(id)
        .map_err(|e| ToolError::from_model(e, "delete custom theme"))?;
    Ok(json!({
        "ok": true,
        "deleted": id,
        "reverted_to_system": reverted,
    }))
}

fn handle_theme_apply(args: &Map<String, Value>, themes: &ThemeStore) -> Result<Value, ToolError> {
    if args.is_empty() {
        return Err(ToolError::invalid(
            "provide at least one field to update (e.g. theme_preset, density, font_scale, corner_style, accent_override, lang)",
        ));
    }
    let updated = themes
        .update_ui_prefs(args)
        .map_err(|e| ToolError::from_model(e, "apply theme"))?;
    Ok(json!({
        "ok": true,
        "ui_prefs": updated,
    }))
}

fn handle_ui_prefs_get(themes: &ThemeStore) -> Result<Value, ToolError> {
    let prefs = themes
        .read_ui_prefs()
        .map_err(|e| ToolError::from_model(e, "read ui.json"))?;
    Ok(json!({
        "file": themes.prefs_path().display().to_string(),
        "ui_prefs": prefs,
    }))
}

fn handle_ui_prefs_update(
    args: &Map<String, Value>,
    themes: &ThemeStore,
) -> Result<Value, ToolError> {
    if args.is_empty() {
        return Err(ToolError::invalid(
            "provide at least one preference field to update",
        ));
    }
    let updated = themes
        .update_ui_prefs(args)
        .map_err(|e| ToolError::from_model(e, "update ui.json"))?;
    Ok(json!({
        "ok": true,
        "file": themes.prefs_path().display().to_string(),
        "ui_prefs": updated,
    }))
}
