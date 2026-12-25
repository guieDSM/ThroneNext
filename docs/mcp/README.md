# ThroneNext MCP Server (`throne-mcp`)

`throne-mcp` is a standalone, zero-unsafe (`#![forbid(unsafe_code)]`) **Model Context Protocol (MCP)** server speaking **JSON-RPC 2.0 over stdio** (`2025-03-26`, backward-compatible with `2024-11-05`).

It lets any MCP-compatible AI agent — **BB**, **Claude Code**, **Codex**, **Antigravity**, **OpenCode**, **Cursor**, or terminal agents — safely:
1. **Diagnose VPN, DNS, and routing issues** (`status_get`, `diagnostics_snapshot`, `logs_tail`, `route_explain`, `traffic_stats`, `profile_test`, `config_validate`).
2. **Manage routes, direct-bypass exceptions, settings, backups, and connections** with strict access-mode controls and **zero credential exposure**.
3. **Create, validate (WCAG 2.1), and live-apply custom desktop UI themes** (`<ui_dir>/themes/<id>.json` + `<ui_dir>/ui.json`) with instant hot-reload in the open `throne-ui` window.

---

## 1. Security Model & Access Modes

### Zero Secret Exposure
`throne-mcp` **never** returns raw secrets over MCP:
- Passwords, `uuid`, `private_key`, `preshared_key`, subscription URL tokens, HWIDs, OTP secrets, Clash API Bearer tokens, and `mixed_auth` credentials are never queried or are replaced with `[redacted]` / `{ "configured": true }`.
- Every tool response passes through a final recursive redaction filter (`redact_value`).

### Access Modes (`--mode`)

| CLI Flag | Diagnostics / Read | UI Themes & `ui.json` Writes | Core Mutations (Routes, Settings, Backups, Connect) |
| --- | :---: | :---: | :---: |
| `--mode full` *(default)* | Allowed | Allowed | Allowed |
| `--mode themes` *(or `--read-only --allow-themes`)* | Allowed | Allowed | **Denied** |
| `--mode read-only` *(or `--read-only`)* | Allowed | **Denied** | **Denied** |

### Lazy Core Connection & Single-Owner Lock (`owner.lock`)
- Theme and UI appearance tools operate directly on `--ui-dir` without spawning `throne-core`, so agents can design and live-reload themes while the desktop app is open!
- Core tools connect lazily to `throne-core` via IPC v1 (`stdin`/`stdout` pipes). If the desktop app currently holds `owner.lock` on `--data-dir`, `throne-mcp` returns a structured `busy` error with an actionable hint instead of crashing.
- If `%LOCALAPPDATA%` is redirected via a OneDrive/corporate junction (reparse point), pass `--data-dir` pointing to a local non-reparse directory (see `XCORE-12` in `docs/security/core-security-audit.md`).

---

## 2. CLI Reference

```text
throne-mcp [--core ABSOLUTE_PATH]
           [--data-dir ABSOLUTE_DIR]
           [--engine-dir ABSOLUTE_DIR]
           [--ui-dir ABSOLUTE_DIR]
           [--mode full|themes|read-only]
           [--read-only] [--allow-themes]
           [--version] [--help]
```

- `--core`: Absolute path to `throne-core` / `throne-core.exe`. If omitted, `throne-mcp` looks beside its own executable.
- `--data-dir`: Absolute path to the core data directory (defaults to `%LOCALAPPDATA%\ThroneNext` on Windows / `$XDG_STATE_HOME/ThroneNext` on Unix).
- `--engine-dir`: Absolute path to `engines/` (defaults to `engines/` beside `--core`).
- `--ui-dir`: Absolute path to the UI preferences directory containing `ui.json` and `themes/` (defaults to `%LOCALAPPDATA%\ThroneNext-UI` on Windows, `~/Library/Application Support/ThroneNext-UI` on macOS, `$XDG_CONFIG_HOME/ThroneNext-UI` on Linux).

---

## 3. Client Configuration Examples

### Claude Code / Cursor / Antigravity / OpenCode (`mcp.json`)

```json
{
  "mcpServers": {
    "throne-next": {
      "command": "C:\\Program Files\\ThroneNext\\throne-mcp.exe",
      "args": ["--mode", "full"]
    }
  }
}
```

### Safe Theme-Only Mode (while Desktop App is running)

```json
{
  "mcpServers": {
    "throne-next-themes": {
      "command": "C:\\Program Files\\ThroneNext\\throne-mcp.exe",
      "args": ["--mode", "themes"]
    }
  }
}
```

### BB MCP Gateway

Add a stdio MCP server pointing to `throne-mcp.exe` (with `--mode themes` for live UI theming alongside the running desktop app, or `--mode full` for full VPN diagnostics & control).

### Codex (`config.toml`)

```toml
[mcp_servers.throne-next]
command = "C:\\Program Files\\ThroneNext\\throne-mcp.exe"
args = ["--mode", "full"]
```

---

## 4. Tools Reference (26 Tools)

### Diagnostics (7)
| Tool | Read-Only | Description |
| --- | :---: | --- |
| `status_get` | Yes | Current connection phase, active profile/route IDs (no secrets), mixed port, system proxy/DNS/TUN flags, recovery state, and capabilities. |
| `diagnostics_snapshot` | Yes | Comprehensive one-shot redacted diagnostic report (status, settings, stats, entity counts, recent warnings/errors, paths, active theme). |
| `logs_tail` | Yes | Last `limit` (1..=500) redacted runtime log entries with optional `level` (`info`/`warn`/`error`) and `query` substring filter. |
| `route_explain` | Yes | Explain which routing rule and outbound match `(domain, ip, port, process, network, protocol, route_id?)`. |
| `traffic_stats` | Yes | Live telemetry counters + paginated historical traffic by `profiles` or `apps`. |
| `profile_test` | Yes | Safe latency/reachability probe (`tcp` or `url`) for up to 32 profile IDs + optional `selector_plan` inspection. |
| `config_validate` | Yes | Dry-run engine validation (`sing-box check` / `xray -test`) for `(profile_id, route_id?, system_proxy?, tun?, system_dns?)`. |

### Control & Routing (11)
| Tool | Mode Required | Description |
| --- | --- | --- |
| `groups_list` | `read-only` | List profile groups and subscription quota metadata (URLs and HWIDs hidden). |
| `profiles_list` | `read-only` | List profiles (filtered by `group_id`/`search`, paginated) with safe metadata only. |
| `routes_list` | `read-only` | List routes; optional `include_rules: true` returns sanitized rules with `remote_url`/`origin` redacted. |
| `exceptions_list` | `read-only` | List direct-bypass exceptions for a route or across all routes. |
| `exception_add` | `full` | Add direct-bypass exceptions (`domain`, `suffix`, `ip`, `process_name:...`, `process_path:...`). |
| `exception_remove` | `full` | Remove direct-bypass exceptions from target route(s). |
| `settings_get` | `read-only` | Read redacted core settings (DNS, TLS defaults, TUN, mixed inbound, bypass list). |
| `settings_update` | `full` | Safely patch core settings (requires idle session). |
| `backups_list` | `read-only` | List authenticated encrypted database snapshots. |
| `backup_create` | `full` | Create a rollback snapshot before modifying routes or settings. |
| `connection_control` | `full` | `connect`, `disconnect`, or `switch_profile` (by `profile_id` and optional `route_id`). |

### Themes & UI Appearance (8)
| Tool | Mode Required | Description |
| --- | --- | --- |
| `themes_list` | `read-only` | List all 14 built-in themes (including pure monochrome `obsidian-mono` and `alabaster-mono`) + custom `<ui_dir>/themes/*.json` + current `ui.json` preferences. |
| `theme_schema` | `read-only` | Full specification of the 24 `colors` tokens (matching `rust-ui` `CustomThemeFile` v1), UI layout options, and WCAG 2.1 requirements. |
| `theme_get` | `read-only` | Full hex `colors` palette + WCAG 2.1 `contrast_report` for any built-in or custom theme. |
| `theme_save` | `themes` | Validate, inherit missing tokens from `inherit_from` (e.g. `obsidian-mono`), check WCAG 2.1 contrast across all 28 pairs, atomically write `<ui_dir>/themes/<id>.json` (`schema_version: 1`, `deny_unknown_fields`-compatible with `rust-ui`), and optionally `apply: true` in `ui.json` for instant live hot-reload. |
| `theme_delete` | `themes` | Delete `<ui_dir>/themes/<id>.json`; safely reverts `theme_preset` to `"system"` if active. |
| `theme_apply` | `themes` | Switch active theme (`"system"`, any of the 14 built-in IDs, or `"custom:<id>"`) and/or update `accent_override`, `density`, `font_scale`, `corner_style`, `compact_sidebar`, `show_speed_graph`, `lang`. |
| `ui_prefs_get` | `read-only` | Read `<ui_dir>/ui.json`. |
| `ui_prefs_update` | `themes` | Validate and atomically update allowed keys in `<ui_dir>/ui.json`, preserving all UI-managed fields (`selected`, `route`, `favorites`). |

---

## 5. Resources & Prompts

### Resources (`resources/list`, `resources/read`)
- `throne://status` — Redacted VPN runtime status JSON.
- `throne://diagnostics` — Full redacted diagnostics snapshot JSON.
- `throne://theme/schema` — Theme token and UI customization schema JSON.
- `throne://theme/current` — Active theme preset, resolved palette + WCAG report, and `ui.json` preferences.
- `throne://themes` — Catalog of all 14 built-in and custom themes.
- `throne://logs/recent` — Last 100 redacted session log entries.

### Prompts (`prompts/list`, `prompts/get`)
- `diagnose-connection` — Step-by-step troubleshooting playbook for VPN, DNS, and routing.
- `create-custom-theme` (`mood` / `style`) — Guided workflow to craft a WCAG-compliant theme (referencing `obsidian-mono` for pure pitch-black monochrome and `alabaster-mono` for pure light monochrome) and live-apply it.
- `configure-routing` (`goal`) — Safe inspect → backup → update → verify routing playbook.

---

## 6. Custom Theme Format v1 (`<ui_dir>/themes/<id>.json`)

`throne-mcp` writes the exact `CustomThemeFile` schema v1 consumed by `rust-ui` (`#[serde(deny_unknown_fields)]`):

- **ID rules:** `^[a-z0-9][a-z0-9_-]{0,47}$` (lowercase ASCII, digits, `-`, `_`; cannot shadow any of the 14 built-in IDs, `"system"`, or Windows reserved device names).
- **Max size:** `32 KiB` (up to `64` custom themes), atomic write, symlinks/reparse points strictly rejected.
- **14 Built-in IDs:**
  - `apple-light` (*Светлая Apple*), `apple-dark` (*Тёмная Apple*)
  - `midnight-oled` (*Полночь OLED*), `graphite` (*Графит*), `nord-frost` (*Северный лёд*), `warm-paper` (*Тёплая бумага*)
  - `catppuccin-mocha` (*Мокко*), `emerald-night` (*Изумрудная ночь*), `rose-pine` (*Розовая сосна*), `solarized-light` (*Солярис (светлая)*)
  - `high-contrast-light` (*Высокий контраст (светлая)*), `high-contrast-dark` (*Высокий контраст (тёмная)*)
  - `obsidian-mono` (*Обсидиан*) — pure monochrome pitch-black OLED (`#000000`) with matte off-white accent (`#f2f2f3`) and zero color cast
  - `alabaster-mono` (*Алебастр*) — pure monochrome off-white paper (`#ffffff`) and ink (`#141416`) with matte charcoal accent (`#18181b`)
- **24 Color Tokens (`colors`):** `canvas`, `rail`, `panel`, `field`, `line`, `outline`, `text`, `subtle`, `tint`, `primary`, `on_primary`, `hovered`, `pressed`, `selected`, `positive`, `positive_bg`, `warning`, `error`, `danger`, `up`, `down`, `track`, `knob` (`#RRGGBB`) and `shadow_alpha` (`0..=255`).
- **Optional Layout Metadata:** `name_ru`, `author`, `description`, `density` (`compact` | `standard` | `comfortable`), `corner_style` (`sharp` | `apple` | `soft`), `font_scale` (`85..=130`).

```json
{
  "schema_version": 1,
  "id": "obsidian-ink",
  "name": "Obsidian Ink",
  "name_ru": "Обсидиан (чернила)",
  "author": "AI Agent",
  "base": "dark",
  "description": "Pure black monochrome OLED variant based on Obsidian",
  "colors": {
    "canvas": "#000000",
    "rail": "#060606",
    "panel": "#0e0e10",
    "field": "#161619",
    "line": "#222226",
    "outline": "#34343a",
    "text": "#f4f4f5",
    "subtle": "#9898a0",
    "tint": "#d4d4d8",
    "primary": "#f2f2f3",
    "on_primary": "#09090b",
    "hovered": "#1a1a1e",
    "pressed": "#242429",
    "selected": "#212126",
    "positive": "#6ee7b7",
    "positive_bg": "#10281f",
    "warning": "#f3c97c",
    "error": "#f59b9e",
    "danger": "#e5636b",
    "up": "#d4d4d8",
    "down": "#a1a1aa",
    "track": "#52525b",
    "knob": "#f4f4f5",
    "shadow_alpha": 112
  },
  "density": "standard",
  "corner_style": "sharp",
  "font_scale": 100
}
```

---

## 7. Ready-to-Use Prompt Example

> **Пользователь → AI-агенту (с подключённым `throne-mcp --mode themes`):**
>
> «Сделай мне чисто-чёрную тему на базе Обсидиана: фон `#000000`, карточки чуть темнее (`#0c0c0e`), острые скругления (`sharp`), без цветного оттенка, сохрани как `obsidian-pure` и сразу примени в интерфейсе.»

Агент выполнит цепочку MCP-вызовов:
1. `theme_get({ "id": "obsidian-mono" })` — получит эталонную чисто-монохромную палитру «Обсидиан» и проверит её WCAG-контраст.
2. `theme_save({ "id": "obsidian-pure", "name": "Obsidian Pure", "name_ru": "Чистый Обсидиан", "base": "dark", "inherit_from": "obsidian-mono", "colors": { "panel": "#0c0c0e", "rail": "#050505" }, "corner_style": "sharp", "apply": true })` — провалидирует все 28 WCAG 2.1 пар, атомарно запишет `<ui_dir>/themes/obsidian-pure.json` и обновит `<ui_dir>/ui.json`, после чего открытое окно `throne-ui` мгновенно применит новую тему.
