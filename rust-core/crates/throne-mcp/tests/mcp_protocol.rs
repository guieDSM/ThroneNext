//! End-to-end integration tests for the real `throne-mcp` binary over stdio
//! JSON-RPC 2.0, including theme lifecycle, path-traversal protection,
//! `--mode read-only` enforcement, and real `throne-core` IPC with strict
//! secret redaction verification.

use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::Duration,
};
use throne_ipc::{Client, Command as CoreCmd, Frame, Reply};
use throne_model::{MixedAuth, Secret, Settings};

const MCP_EXE: &str = env!("CARGO_BIN_EXE_throne-mcp");

fn locate_core_exe() -> PathBuf {
    if let Some(p) = std::env::var_os("CARGO_BIN_EXE_throne-core") {
        let p = PathBuf::from(p);
        if p.is_file() {
            return p;
        }
    }
    let mcp = Path::new(MCP_EXE);
    let sibling = mcp.with_file_name(format!("throne-core{}", std::env::consts::EXE_SUFFIX));
    if sibling.is_file() {
        return sibling;
    }
    // Build throne-core on demand when running `-p throne-mcp` in isolation.
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        .args([
            "build",
            "--locked",
            "-p",
            "throne-core",
            "--bin",
            "throne-core",
        ])
        .status()
        .expect("invoke cargo build for throne-core");
    assert!(status.success(), "building throne-core failed");
    assert!(
        sibling.is_file(),
        "expected throne-core binary at {}",
        sibling.display()
    );
    sibling
}

struct McpHarness {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpHarness {
    fn spawn(args: &[&str]) -> Self {
        let mut child = Command::new(MCP_EXE)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn throne-mcp");
        let stdin = Some(child.stdin.take().expect("mcp stdin"));
        let stdout = BufReader::new(child.stdout.take().expect("mcp stdout"));
        Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn send_notification(&mut self, method: &str, params: Value) {
        let msg = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        });
        let stdin = self.stdin.as_mut().expect("stdin open");
        serde_json::to_writer(&mut *stdin, &msg).expect("write notification");
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        let stdin = self.stdin.as_mut().expect("stdin open");
        serde_json::to_writer(&mut *stdin, &msg).expect("write request");
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();

        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read response");
        assert!(n > 0, "unexpected EOF from throne-mcp");
        let resp: Value = serde_json::from_str(&line).expect("parse response JSON");
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], id);
        resp
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> (bool, Value) {
        let resp = self.request(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments
            }),
        );
        assert!(
            resp.get("error").is_none(),
            "unexpected JSON-RPC error for tool {name}: {resp}"
        );
        let result = &resp["result"];
        let is_error = result["isError"].as_bool().unwrap_or(false);
        let structured = result["structuredContent"].clone();
        (is_error, structured)
    }

    fn initialize(&mut self) -> Value {
        let resp = self.request(
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "mcp-test", "version": "1.0.0" }
            }),
        );
        self.send_notification("notifications/initialized", json!({}));
        resp["result"].clone()
    }

    fn close(mut self) {
        self.stdin.take();
        let status = self.child.wait().expect("wait throne-mcp");
        assert!(status.success(), "throne-mcp exited with {status}");
    }
}

impl Drop for McpHarness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn core_call(client: &mut Client, cmd: CoreCmd) -> Reply {
    let id = client.send(cmd).expect("send IPC");
    loop {
        match client.receive(Duration::from_secs(20)).expect("recv IPC") {
            Some(Frame::Response { id: rid, result }) if rid == id => return result,
            Some(Frame::Event { .. }) => continue,
            other => panic!("unexpected IPC frame: {:?}", other.map(|_| "frame")),
        }
    }
}

#[test]
fn mcp_protocol_themes_resources_prompts_and_security() {
    let ui_dir = tempfile::tempdir().unwrap();
    let ui_dir_str = ui_dir.path().to_str().unwrap();

    // Pre-populate ui.json with an extra UI-owned field to confirm preservation.
    fs::write(
        ui_dir.path().join("ui.json"),
        r#"{"lang":"ru","favorites":[7,11],"ui_only_token":"keep-me"}"#,
    )
    .unwrap();

    let mut mcp = McpHarness::spawn(&["--ui-dir", ui_dir_str]);

    // 1. Handshake, ping, tools/list, resources/list, prompts/list.
    let init = mcp.initialize();
    assert_eq!(init["protocolVersion"], "2025-03-26");
    assert_eq!(init["serverInfo"]["name"], "throne-mcp");
    assert!(init["capabilities"]["tools"].is_object());
    assert!(init["capabilities"]["resources"].is_object());
    assert!(init["capabilities"]["prompts"].is_object());

    let ping = mcp.request("ping", json!({}));
    assert_eq!(ping["result"], json!({}));

    let tools_resp = mcp.request("tools/list", json!({}));
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    assert!(
        tools.len() >= 20,
        "expected >= 20 MCP tools, found {}",
        tools.len()
    );
    for required in [
        "status_get",
        "diagnostics_snapshot",
        "logs_tail",
        "route_explain",
        "traffic_stats",
        "profile_test",
        "config_validate",
        "groups_list",
        "profiles_list",
        "routes_list",
        "exceptions_list",
        "exception_add",
        "exception_remove",
        "settings_get",
        "settings_update",
        "backups_list",
        "backup_create",
        "connection_control",
        "themes_list",
        "theme_schema",
        "theme_get",
        "theme_save",
        "theme_delete",
        "theme_apply",
        "ui_prefs_get",
        "ui_prefs_update",
    ] {
        assert!(
            tools.iter().any(|t| t["name"] == required),
            "missing required tool: {required}"
        );
    }

    let res_list = mcp.request("resources/list", json!({}));
    let resources = res_list["result"]["resources"].as_array().unwrap();
    assert_eq!(resources.len(), 6);
    for uri in [
        "throne://status",
        "throne://diagnostics",
        "throne://theme/schema",
        "throne://theme/current",
        "throne://themes",
        "throne://logs/recent",
    ] {
        assert!(resources.iter().any(|r| r["uri"] == uri), "missing {uri}");
    }

    let schema_res = mcp.request("resources/read", json!({ "uri": "throne://theme/schema" }));
    let schema_text = schema_res["result"]["contents"][0]["text"]
        .as_str()
        .unwrap();
    let schema_val: Value = serde_json::from_str(schema_text).unwrap();
    assert_eq!(schema_val["builtin_ids"].as_array().unwrap().len(), 12);

    let prompts_list = mcp.request("prompts/list", json!({}));
    let prompts = prompts_list["result"]["prompts"].as_array().unwrap();
    assert_eq!(prompts.len(), 3);

    let theme_prompt = mcp.request(
        "prompts/get",
        json!({ "name": "create-custom-theme", "arguments": { "mood": "nordic twilight" } }),
    );
    let prompt_text = theme_prompt["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(prompt_text.contains("nordic twilight"));
    assert!(prompt_text.contains("theme_save"));

    // 2. Full custom theme lifecycle: list -> schema -> save(apply=true) -> verify files -> get -> delete -> verify revert.
    let (err, list) = mcp.call_tool("themes_list", json!({}));
    assert!(!err);
    assert_eq!(list["builtin_count"], 12);
    assert_eq!(list["custom_count"], 0);

    let (err, schema) = mcp.call_tool("theme_schema", json!({}));
    assert!(!err);
    assert_eq!(schema["schema_version"], 1);

    let (err, saved) = mcp.call_tool(
        "theme_save",
        json!({
            "id": "aurora-night",
            "name": "Aurora Night",
            "description": "Northern lights dark theme",
            "author": "AI Agent",
            "mode": "dark",
            "base": "apple-dark",
            "palette": {
                "canvas": "#0d131a",
                "primary": "#1d6fe2",
                "tint": "#7ec4ff"
            },
            "apply": true
        }),
    );
    assert!(!err, "theme_save failed: {saved}");
    assert_eq!(saved["applied"], true);
    assert_eq!(saved["theme_preset"], "custom:aurora-night");
    assert_eq!(saved["contrast_report"]["aa_passed"], true);

    // Verify files created on disk and ui.json updated with unknown fields preserved.
    let theme_file = ui_dir.path().join("themes").join("aurora-night.json");
    assert!(theme_file.is_file());
    let prefs_on_disk: Value =
        serde_json::from_str(&fs::read_to_string(ui_dir.path().join("ui.json")).unwrap()).unwrap();
    assert_eq!(prefs_on_disk["theme_preset"], "custom:aurora-night");
    assert_eq!(prefs_on_disk["theme"], "dark");
    assert_eq!(prefs_on_disk["ui_only_token"], "keep-me");
    assert_eq!(prefs_on_disk["favorites"], json!([7, 11]));

    let (err, fetched) = mcp.call_tool("theme_get", json!({ "id": "aurora-night" }));
    assert!(!err);
    assert_eq!(fetched["is_custom"], true);
    assert_eq!(fetched["theme"]["palette"]["canvas"], "#0d131a");
    assert_eq!(fetched["contrast_report"]["aa_passed"], true);

    // Read throne://theme/current resource and verify active custom theme resolves.
    let cur_res = mcp.request("resources/read", json!({ "uri": "throne://theme/current" }));
    let cur_val: Value =
        serde_json::from_str(cur_res["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(cur_val["theme_preset"], "custom:aurora-night");
    assert_eq!(cur_val["resolved"]["theme"]["id"], "aurora-night");

    // Delete active custom theme -> safely reverts theme_preset back to "system".
    let (err, deleted) = mcp.call_tool("theme_delete", json!({ "id": "aurora-night" }));
    assert!(!err);
    assert_eq!(deleted["reverted_to_system"], true);
    assert!(!theme_file.exists());
    let prefs_reverted: Value =
        serde_json::from_str(&fs::read_to_string(ui_dir.path().join("ui.json")).unwrap()).unwrap();
    assert_eq!(prefs_reverted["theme_preset"], "system");
    assert_eq!(prefs_reverted["ui_only_token"], "keep-me");

    // 3. Path traversal, Windows reserved names, uppercase, >48 chars, and invalid hex MUST be rejected.
    for bad_id in [
        "../evil",
        "..\\evil",
        "CON",
        "con",
        "UpperCase",
        &"x".repeat(49),
    ] {
        let (err, payload) = mcp.call_tool(
            "theme_save",
            json!({
                "id": bad_id,
                "name": "Bad",
                "mode": "dark"
            }),
        );
        assert!(err, "theme_save must reject id '{bad_id}': {payload}");

        let (err, payload) = mcp.call_tool("theme_delete", json!({ "id": bad_id }));
        assert!(err, "theme_delete must reject id '{bad_id}': {payload}");
    }

    let (err, payload) = mcp.call_tool(
        "theme_save",
        json!({
            "id": "bad-hex",
            "name": "Bad Hex",
            "mode": "dark",
            "palette": { "canvas": "not-a-color" }
        }),
    );
    assert!(err, "theme_save must reject invalid hex: {payload}");

    mcp.close();
}

#[test]
fn mcp_with_real_throne_core_redacts_secrets_and_enforces_read_only() {
    let core_exe = locate_core_exe();
    let data_dir = tempfile::tempdir().unwrap();
    let ui_dir = tempfile::tempdir().unwrap();

    // Seed isolated throne-core data directory with secret-bearing profiles and mixed_auth.
    let secret_uuid = "99999999-8888-4777-8666-555555555555";
    let secret_trojan_pw = "ULTRA_SECRET_TROJAN_PW_98765";
    let secret_mixed_user = "SECRET_MIXED_USER_111";
    let secret_mixed_pw = "SECRET_MIXED_PASS_222";
    {
        let mut client = Client::connect(
            &core_exe,
            Some(data_dir.path()),
            None,
            Duration::from_secs(15),
        )
        .expect("connect to throne-core to seed test data");
        let Reply::Groups(groups) = core_call(&mut client, CoreCmd::Groups {}) else {
            panic!("expected Groups");
        };
        let gid = groups[0].id;

        let links = format!(
            "vless://{secret_uuid}@93.184.216.34:443?security=tls&sni=example.org#SecretVless\n\
             trojan://{secret_trojan_pw}@93.184.216.34:443?sni=example.org#SecretTrojan"
        );
        core_call(
            &mut client,
            CoreCmd::Import {
                group_id: gid,
                data: Secret(links),
                replace: false,
            },
        );
        let settings = Settings {
            mixed_auth: Some(MixedAuth {
                username: Secret(secret_mixed_user.into()),
                password: Secret(secret_mixed_pw.into()),
            }),
            ..Settings::default()
        };
        core_call(
            &mut client,
            CoreCmd::SetSettings {
                settings: Box::new(settings),
            },
        );
        client.shutdown(Duration::from_secs(10)).unwrap();
    }

    let core_str = core_exe.to_str().unwrap();
    let data_str = data_dir.path().to_str().unwrap();
    let ui_str = ui_dir.path().to_str().unwrap();

    // 1. Full mode against real throne-core.
    {
        let mut mcp = McpHarness::spawn(&[
            "--core",
            core_str,
            "--data-dir",
            data_str,
            "--ui-dir",
            ui_str,
        ]);
        mcp.initialize();

        let (err, status) = mcp.call_tool("status_get", json!({}));
        assert!(!err, "status_get failed: {status}");
        assert_eq!(status["phase"], "disconnected");

        let (err, diag) = mcp.call_tool("diagnostics_snapshot", json!({}));
        assert!(!err, "diagnostics_snapshot failed: {diag}");
        assert_eq!(diag["core"]["connected"], true);
        assert_eq!(diag["core"]["counts"]["profiles"], 2);

        let (err, profiles) = mcp.call_tool("profiles_list", json!({}));
        assert!(!err, "profiles_list failed: {profiles}");
        assert_eq!(profiles["count"], 2);

        let (err, settings) = mcp.call_tool("settings_get", json!({}));
        assert!(!err, "settings_get failed: {settings}");
        assert_eq!(settings["mixed_auth"]["configured"], true);

        // STRICT SECRET REDACTION CHECK across all returned payloads!
        let combined = format!("{status}{diag}{profiles}{settings}");
        for secret in [
            secret_uuid,
            secret_trojan_pw,
            secret_mixed_user,
            secret_mixed_pw,
        ] {
            assert!(
                !combined.contains(secret),
                "SECRET LEAKED OVER MCP: {secret}"
            );
        }

        // Route explain -> exception_add -> exceptions_list -> route_explain(direct) -> exception_remove.
        let (err, explain_before) =
            mcp.call_tool("route_explain", json!({ "domain": "bank.example.org" }));
        assert!(!err, "route_explain failed: {explain_before}");
        assert_eq!(explain_before["decision"]["target"], "proxy");

        let (err, added) =
            mcp.call_tool("exception_add", json!({ "entries": ["bank.example.org"] }));
        assert!(!err, "exception_add failed: {added}");

        let (err, ex_list) = mcp.call_tool("exceptions_list", json!({}));
        assert!(!err, "exceptions_list failed: {ex_list}");
        let ex_dump = serde_json::to_string(&ex_list).unwrap();
        assert!(ex_dump.contains("bank.example.org"));

        let (err, explain_after) =
            mcp.call_tool("route_explain", json!({ "domain": "bank.example.org" }));
        assert!(!err);
        assert_eq!(explain_after["decision"]["target"], "direct");

        let (err, removed) = mcp.call_tool(
            "exception_remove",
            json!({ "entries": ["bank.example.org"] }),
        );
        assert!(!err, "exception_remove failed: {removed}");

        // Backup create & list.
        let (err, created) = mcp.call_tool("backup_create", json!({}));
        assert!(!err, "backup_create failed: {created}");
        assert!(created["backup"]["bytes"].as_u64().unwrap() > 0);

        let (err, backups) = mcp.call_tool("backups_list", json!({}));
        assert!(!err, "backups_list failed: {backups}");
        assert_eq!(backups["count"], 1);

        mcp.close();
    }

    // 2. Read-only mode MUST reject ALL mutations while still allowing diagnostics.
    {
        let mut mcp = McpHarness::spawn(&[
            "--core",
            core_str,
            "--data-dir",
            data_str,
            "--ui-dir",
            ui_str,
            "--mode",
            "read-only",
        ]);
        mcp.initialize();

        let (err, status) = mcp.call_tool("status_get", json!({}));
        assert!(!err, "read-only status_get should succeed: {status}");

        for (tool, args) in [
            ("exception_add", json!({ "entries": ["example.com"] })),
            ("exception_remove", json!({ "entries": ["example.com"] })),
            ("settings_update", json!({ "stats": false })),
            ("backup_create", json!({})),
            ("connection_control", json!({ "action": "disconnect" })),
            (
                "theme_save",
                json!({ "id": "blocked-theme", "name": "Blocked", "mode": "dark" }),
            ),
            ("theme_apply", json!({ "theme_preset": "apple-dark" })),
            ("ui_prefs_update", json!({ "font_scale": 110 })),
        ] {
            let (err, payload) = mcp.call_tool(tool, args);
            assert!(err, "read-only mode MUST deny {tool}: {payload}");
            assert_eq!(payload["error"], "permission_denied");
        }

        mcp.close();
    }
}
