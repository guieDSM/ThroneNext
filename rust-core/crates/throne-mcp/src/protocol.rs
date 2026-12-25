//! MCP JSON-RPC 2.0 over stdio transport, resources, prompts, and dispatch loop.

use crate::{
    core_bridge::CoreBridge,
    themes::{ThemeStore, theme_schema_json},
    tools::{AccessMode, build_diagnostics_snapshot, build_themes_list, execute_tool, list_tools},
};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use throne_model::strict_json;

pub const PROTOCOL_LATEST: &str = "2025-03-26";
pub const PROTOCOL_COMPAT: &str = "2024-11-05";
const MAX_LINE_BYTES: usize = 1024 * 1024;

const SERVER_INSTRUCTIONS: &str = "\
ThroneNext VPN & UI MCP server. \
Use diagnostics_snapshot / status_get / logs_tail / route_explain to diagnose connectivity and routing issues. \
Always call backup_create before modifying routes or settings. \
Use themes_list / theme_schema / theme_save(apply=true) / theme_apply to design and live-apply WCAG-checked custom UI themes in <ui_dir>/themes/<id>.json and <ui_dir>/ui.json. \
All credentials and secrets are strictly redacted and never returned over MCP.";

pub struct McpServer {
    core: CoreBridge,
    themes: ThemeStore,
    mode: AccessMode,
    initialized: bool,
}

impl McpServer {
    pub fn new(core: CoreBridge, themes: ThemeStore, mode: AccessMode) -> Self {
        Self {
            core,
            themes,
            mode,
            initialized: false,
        }
    }

    /// Run newline-delimited JSON-RPC 2.0 over `input` and `output` until EOF.
    pub fn serve<R: Read, W: Write>(&mut self, input: R, mut output: W) -> std::io::Result<()> {
        let mut reader = BufReader::with_capacity(16 * 1024, input);
        let mut line = Vec::with_capacity(4096);
        loop {
            line.clear();
            let n = read_bounded_line(&mut reader, &mut line, MAX_LINE_BYTES)?;
            if n == 0 {
                break;
            }
            let trimmed = trim_ascii_whitespace(&line);
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.len() > MAX_LINE_BYTES {
                let err = jsonrpc_error(Value::Null, -32600, "Message exceeds 1 MiB limit", None);
                write_json_line(&mut output, &err)?;
                continue;
            }
            if let Some(reply) = self.handle_bytes(trimmed) {
                write_json_line(&mut output, &reply)?;
            }
        }
        self.core.shutdown();
        Ok(())
    }

    /// Handle one raw JSON-RPC payload; returns `None` for notifications.
    pub fn handle_bytes(&mut self, bytes: &[u8]) -> Option<Value> {
        let msg = match strict_json(bytes, MAX_LINE_BYTES) {
            Ok(v) => v,
            Err(_) => {
                return Some(jsonrpc_error(
                    Value::Null,
                    -32700,
                    "Parse error: invalid JSON",
                    None,
                ));
            }
        };
        self.handle_message(msg)
    }

    pub fn handle_message(&mut self, msg: Value) -> Option<Value> {
        let Some(obj) = msg.as_object() else {
            return Some(jsonrpc_error(
                Value::Null,
                -32600,
                "Invalid Request: expected JSON object",
                None,
            ));
        };
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            let id = obj.get("id").cloned().unwrap_or(Value::Null);
            return Some(jsonrpc_error(
                id,
                -32600,
                "Invalid Request: jsonrpc must be '2.0'",
                None,
            ));
        }
        let id = obj.get("id").cloned();
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return id.map(|id| jsonrpc_error(id, -32600, "Invalid Request: missing method", None));
        };
        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no `id` and expect no response.
        if id.is_none() {
            if method == "notifications/initialized" {
                self.initialized = true;
            }
            return None;
        }
        let id = id.unwrap_or(Value::Null);

        match method {
            "initialize" => Some(self.handle_initialize(id, &params)),
            "ping" => Some(jsonrpc_ok(id, json!({}))),
            "tools/list" => Some(jsonrpc_ok(id, json!({ "tools": list_tools() }))),
            "tools/call" => Some(self.handle_tools_call(id, &params)),
            "resources/list" => Some(jsonrpc_ok(id, json!({ "resources": list_resources() }))),
            "resources/read" => Some(self.handle_resources_read(id, &params)),
            "prompts/list" => Some(jsonrpc_ok(id, json!({ "prompts": list_prompts() }))),
            "prompts/get" => Some(self.handle_prompts_get(id, &params)),
            _ => Some(jsonrpc_error(
                id,
                -32601,
                &format!("Method not found: {method}"),
                None,
            )),
        }
    }

    fn handle_initialize(&mut self, id: Value, params: &Value) -> Value {
        let requested = params
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or(PROTOCOL_LATEST);
        let negotiated = match requested {
            PROTOCOL_COMPAT => PROTOCOL_COMPAT,
            _ => PROTOCOL_LATEST,
        };
        self.initialized = true;
        jsonrpc_ok(
            id,
            json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false },
                    "prompts": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "throne-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": SERVER_INSTRUCTIONS
            }),
        )
    }

    fn handle_tools_call(&mut self, id: Value, params: &Value) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return jsonrpc_error(id, -32602, "Invalid params: missing tool name", None);
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        match execute_tool(name, &args, self.mode, &mut self.core, &self.themes) {
            Ok(data) => {
                let text = serde_json::to_string_pretty(&data).unwrap_or_else(|_| "{}".into());
                jsonrpc_ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "structuredContent": data,
                        "isError": false
                    }),
                )
            }
            Err(err) => {
                let payload = err.to_json();
                let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into());
                jsonrpc_ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "structuredContent": payload,
                        "isError": true
                    }),
                )
            }
        }
    }

    fn handle_resources_read(&mut self, id: Value, params: &Value) -> Value {
        let Some(uri) = params.get("uri").and_then(Value::as_str) else {
            return jsonrpc_error(id, -32602, "Invalid params: missing uri", None);
        };
        let payload = match uri {
            "throne://status" => {
                match execute_tool(
                    "status_get",
                    &json!({}),
                    self.mode,
                    &mut self.core,
                    &self.themes,
                ) {
                    Ok(v) => v,
                    Err(e) => e.to_json(),
                }
            }
            "throne://diagnostics" => {
                build_diagnostics_snapshot(&mut self.core, &self.themes, self.mode)
            }
            "throne://theme/schema" => theme_schema_json(),
            "throne://theme/current" => {
                let prefs = self.themes.read_ui_prefs().unwrap_or_default();
                let preset = prefs
                    .get("theme_preset")
                    .and_then(Value::as_str)
                    .unwrap_or("system")
                    .to_string();
                let resolved = if preset == "system" {
                    None
                } else {
                    self.themes
                        .get_theme(&preset)
                        .ok()
                        .map(|(def, custom, report)| {
                            json!({
                                "is_custom": custom,
                                "theme": def,
                                "contrast_report": report,
                            })
                        })
                };
                json!({
                    "theme_preset": preset,
                    "resolved": resolved,
                    "ui_prefs": prefs,
                })
            }
            "throne://themes" => match build_themes_list(&self.themes) {
                Ok(v) => v,
                Err(e) => e.to_json(),
            },
            "throne://logs/recent" => {
                self.core.drain_events();
                let entries = self.core.recent_logs(100, None, None);
                json!({
                    "connected": self.core.is_connected(),
                    "count": entries.len(),
                    "entries": entries,
                })
            }
            _ => {
                return jsonrpc_error(id, -32002, &format!("Resource not found: {uri}"), None);
            }
        };

        let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into());
        jsonrpc_ok(
            id,
            json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": text
                }]
            }),
        )
    }

    fn handle_prompts_get(&self, id: Value, params: &Value) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return jsonrpc_error(id, -32602, "Invalid params: missing prompt name", None);
        };
        let args = params
            .get("arguments")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

        match name {
            "diagnose-connection" => jsonrpc_ok(
                id,
                json!({
                    "description": "Step-by-step VPN, DNS, and routing diagnostics workflow.",
                    "messages": [{
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": "Diagnose the user's ThroneNext VPN connection step by step:\n\
                1. Call `diagnostics_snapshot` and `status_get` to inspect runtime phase, recovery_pending, capabilities, and settings.\n\
                2. Call `logs_tail` (limit=50) to check recent warnings/errors.\n\
                3. If a specific website or app fails, call `route_explain` with its domain/IP/process to verify which rule and outbound matched.\n\
                4. Call `profile_test` (kind='tcp' or 'url') on the active or candidate profiles to check reachability and latency.\n\
                5. If config validation is in doubt, call `config_validate` before suggesting changes.\n\
                6. Summarize root cause and actionable next steps clearly; never request or print raw credentials."
                        }
                    }]
                }),
            ),
            "create-custom-theme" => {
                let mood = args
                    .get("mood")
                    .or_else(|| args.get("style"))
                    .and_then(Value::as_str)
                    .unwrap_or("modern, calm, high-legibility");
                jsonrpc_ok(
                    id,
                    json!({
                        "description": "Design and live-apply a WCAG-compliant custom ThroneNext UI theme.",
                        "messages": [{
                            "role": "user",
                            "content": {
                                "type": "text",
                                "text": format!(
                                    "Create a custom ThroneNext UI theme matching the requested style/mood: \"{mood}\".\n\
                    1. Call `theme_schema` and `themes_list` to review all 24 color tokens and all 14 built-in themes (use `obsidian-mono` as the reference pure pitch-black monochrome theme with zero color cast, or `alabaster-mono` for pure light monochrome).\n\
                    2. Choose `base` ('light' or 'dark') and an optional `inherit_from` built-in theme (e.g. `obsidian-mono`, `alabaster-mono`, `apple-dark`) to inherit omitted tokens from.\n\
                    3. Design a cohesive `#RRGGBB` `colors` map where every text/subtle/tint/positive/warning/error foreground achieves >= 4.5:1 WCAG 2.1 AA contrast over canvas, rail, panel, field, and primary/danger fills.\n\
                    4. Call `theme_save` with a clean lowercase `id` (`^[a-z0-9][a-z0-9_-]{{0,47}}$`), `base`, `colors`, optional `density`/`corner_style`/`font_scale`, and `apply: true` so the desktop UI hot-reloads it immediately.\n\
                    5. Inspect `contrast_report` in the tool response; if any warning appears, refine the colors and save again until `aa_passed` is true."
                                )
                            }
                        }]
                    }),
                )
            }
            "configure-routing" => {
                let goal = args
                    .get("goal")
                    .and_then(Value::as_str)
                    .unwrap_or("adjust direct-bypass exceptions safely");
                jsonrpc_ok(
                    id,
                    json!({
                        "description": "Safely inspect, back up, and update routing rules and exceptions.",
                        "messages": [{
                            "role": "user",
                            "content": {
                                "type": "text",
                                "text": format!(
                                    "Safely configure ThroneNext routing for the user's goal: \"{goal}\".\n\
                    1. Call `routes_list` and `exceptions_list` to inspect the current routing policy.\n\
                    2. Call `route_explain` for the target domains/IPs/apps BEFORE changing anything.\n\
                    3. Call `backup_create` first to record a rollback snapshot (disconnect first if a session is active).\n\
                    4. Apply the minimal change with `exception_add` or `exception_remove`.\n\
                    5. Re-run `route_explain` to confirm the new routing decision matches the user's goal."
                                )
                            }
                        }]
                    }),
                )
            }
            _ => jsonrpc_error(id, -32602, &format!("Unknown prompt: {name}"), None),
        }
    }
}

fn list_resources() -> Value {
    json!([
        {
            "uri": "throne://status",
            "name": "VPN Status",
            "description": "Current VPN runtime state, active profile/route IDs, mixed port, and capabilities (no secrets).",
            "mimeType": "application/json"
        },
        {
            "uri": "throne://diagnostics",
            "name": "Diagnostics Snapshot",
            "description": "Comprehensive redacted diagnostic report combining status, settings, stats, counts, and UI theme state.",
            "mimeType": "application/json"
        },
        {
            "uri": "throne://theme/schema",
            "name": "UI Theme Token Schema",
            "description": "Full specification of the 24 theme tokens, UI appearance preferences, and WCAG 2.1 contrast requirements.",
            "mimeType": "application/json"
        },
        {
            "uri": "throne://theme/current",
            "name": "Current Active Theme",
            "description": "Currently active UI theme preset, resolved palette with WCAG report, and ui.json preferences.",
            "mimeType": "application/json"
        },
        {
            "uri": "throne://themes",
            "name": "All Available Themes",
            "description": "Catalog of all 14 built-in themes (including pure monochrome obsidian-mono and alabaster-mono) and all custom themes from <ui_dir>/themes/*.json.",
            "mimeType": "application/json"
        },
        {
            "uri": "throne://logs/recent",
            "name": "Recent Redacted Logs",
            "description": "Last 100 redacted runtime log events from the current session.",
            "mimeType": "application/json"
        }
    ])
}

fn list_prompts() -> Value {
    json!([
        {
            "name": "diagnose-connection",
            "description": "Step-by-step system workflow to diagnose VPN connectivity, DNS, and routing problems.",
            "arguments": []
        },
        {
            "name": "create-custom-theme",
            "description": "Guided workflow to design a custom WCAG-compliant UI theme and live-apply it to ThroneNext.",
            "arguments": [
                {
                    "name": "mood",
                    "description": "Desired aesthetic, color palette mood, or style (e.g. 'pure black monochrome based on obsidian-mono', 'warm minimalist light').",
                    "required": false
                },
                {
                    "name": "style",
                    "description": "Alias for mood describing the visual style.",
                    "required": false
                }
            ]
        },
        {
            "name": "configure-routing",
            "description": "Safe workflow to inspect routes, create a backup snapshot, update exceptions, and verify with route_explain.",
            "arguments": [
                {
                    "name": "goal",
                    "description": "Desired routing or direct-bypass goal (e.g. 'bypass local bank domains and steam.exe').",
                    "required": false
                }
            ]
        }
    ])
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut err = json!({
        "code": code,
        "message": message
    });
    if let Some(d) = data {
        err["data"] = d;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err
    })
}

fn write_json_line<W: Write>(out: &mut W, value: &Value) -> std::io::Result<()> {
    serde_json::to_writer(&mut *out, value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    out.write_all(b"\n")?;
    out.flush()
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<usize> {
    let mut total = 0usize;
    let mut overflow = false;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(total);
        }
        let nl = buf.iter().position(|&b| b == b'\n');
        let take = nl.map_or(buf.len(), |i| i + 1);
        total = total.saturating_add(take);
        if !overflow {
            if out.len().saturating_add(take) <= max_bytes + 1 {
                out.extend_from_slice(&buf[..take]);
            } else {
                overflow = true;
                out.resize(max_bytes + 1, b' ');
            }
        }
        reader.consume(take);
        if nl.is_some() {
            return Ok(total);
        }
    }
}

fn trim_ascii_whitespace(mut slice: &[u8]) -> &[u8] {
    while let Some(&first) = slice.first() {
        if first.is_ascii_whitespace() {
            slice = &slice[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = slice.last() {
        if last.is_ascii_whitespace() {
            slice = &slice[..slice.len() - 1];
        } else {
            break;
        }
    }
    slice
}
