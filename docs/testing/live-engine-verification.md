# Live Engine Verification Report (`throne-core` + `sing-box` / `xray`)

This report documents automated live-engine verification on Windows (x86_64), Linux cross-compilation checks (`x86_64-unknown-linux-gnu`), measured RAM/CPU footprints for release `throne-core.exe` alongside real `sing-box.exe` and `xray.exe`, and a manual pre-release checklist for TUN + UAC + external VPN testing.

---

## 1. Environment & Engine Binaries

| Component | Details |
|---|---|
| OS / Arch | Windows x86_64 (`x86_64-pc-windows-gnu`) |
| Rust Toolchain | `rustc 1.100.1` (`20ddd0171`), `cargo`, `rustfmt`, `clippy` |
| `throne-core.exe` (release) | `7.74 MiB` (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`) |
| `sing-box.exe` | Throneproj fork (`go1.26.12 windows/amd64`, `57.95 MiB`), tags: `with_quic,with_gvisor,with_wireguard,with_utls,with_clash_api,with_tailscale,with_purego,with_naive_outbound,badlinkname,tfogo_checklinkname0` |
| `xray.exe` | `Xray 26.7.28 Custom` (Throneproj fork, `go1.26.12 windows/amd64`, `31.19 MiB`) |
| `libcronet.dll` | Present in engine directory (`9.09 MiB`) |
| Host Network Safety | Zero external internet traffic; Windows WinINet proxy (`ProxyEnable = 0x0`, `ProxyOverride = localhost;127.*;[::1]`), DNS, and TUN were untouched before and after all runs. |

---

## 2. Exact Commands to Reproduce

### PowerShell toolchain & environment setup (Windows)

```powershell
$short = Join-Path $env:TEMP "rt"
$env:PATH = "$short\rust\bin;$short\w64devkit\bin;$env:PATH"
$env:CARGO_HOME = "$short\cargo-home"
$env:LIBRARY_PATH = "$short\rust\lib\rustlib\x86_64-pc-windows-gnu\lib\self-contained"
$env:CARGO_TARGET_DIR = Join-Path $env:TEMP "thr-core-target"

# Absolute directory containing sing-box.exe and xray.exe
$engines = "<ABS_PATH_TO_ENGINES>"
$env:THRONE_TEST_ENGINES = $engines
$env:THRONE_TEST_FORK = $engines
```

### Verification commands (inside `rust-core/`)

```powershell
# 1. Formatting, compile check, clippy, unit/integration suite
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace

# 2. IPC v1 schema & contract verification
cargo run --locked -p throne-ipc --features schema --example schema -- --check ../docs/contracts

# 3. All existing ignored live tests (13 tests across workspace)
cargo test --locked --workspace -- --ignored --nocapture

# 4. New loopback E2E live engine suite (6 tests)
cargo test --locked --test live_engines -- --ignored --nocapture

# 5. Release build
cargo build --release --locked --workspace
```

---

## 3. Live Test Coverage & Results

### A. Existing `#[ignore]` Live & Host Read-Only Tests (13 / 13 passed)

| Crate / Test File | Test Name | Verification Scope | Result |
|---|---|---|---|
| `throne-config/tests/plans.rs` | `external_dns_validation` | Offline `sing-box check -c stdin` of advanced DNS plans (upstream + fork) | PASS |
| `throne-config/tests/plans.rs` | `fork_tls_defaults_yield_to_local_flags_and_preserve_the_stored_profile` | Fork TLS fragment / `mixedcase_sni` / uTLS defaults validated by `sing-box` | PASS |
| `throne-config/tests/plans.rs` | `warp_wraps_the_selected_outbound_and_bypass_never_becomes_direct` | WireGuard WARP detour & `warp-bypass` validated by `sing-box` | PASS |
| `throne-config/tests/plans.rs` | `external_validation` | `sing-box check` and `xray run -test` on chains, autoselector, freedom outbounds | PASS |
| `throne-core/tests/compatibility.rs` | `upstream_engines_accept_link_plans` | 17 upstream + 5 fork protocol share links accepted by real `sing-box` & `xray` | PASS |
| `throne-core/tests/daemon.rs` | `install_check_tamper_and_remove_rule_set` | Compile real `.srs` via `sing-box`, install via IPC, validate, detect tamper, remove | PASS |
| `throne-core/tests/daemon.rs` | `eof_and_force_kill_stop_the_engine` | Clean stdin EOF and hard `kill()` tear down `sing-box` listener | PASS |
| `throne-core/tests/diagnostic.rs` | `authenticated_probe_cancels_while_proxy_is_holding_the_request` | Real `sing-box` URL probe delivers `CONNECT` and cancels cleanly in < 3s | PASS |
| `throne-core/tests/selector.rs` | `multiple_xray_members_share_a_child_and_support_switching` | Shared `xray` child process + live Clash API switching (`urltest` & `throne` modes) | PASS |
| `throne-engine/tests/lifecycle.rs` | `real_dns_answers_with_no_mixed_listener` | Real `sing-box` UDP DNS inbound answering A & AAAA predefined rules | PASS |
| `throne-engine/tests/lifecycle.rs` | `roundtrip_via_real_mixed_and_xray` | Real loopback HTTP traffic + telemetry counters through `sing-box` and `xray` | PASS |
| `throne-sys/src/windows/dns.rs` | `os::dns::tests::read_only_dns_snapshot` | Read-only snapshot of default Windows adapter static DNS state | PASS |
| `throne-sys/src/windows/proxy.rs` | `os::proxy::tests::read_only_wininet_snapshot` | Read-only snapshot of current-user WinINet proxy settings | PASS |

### B. New End-to-End Live Engine Suite (`rust-core/crates/throne-core/tests/live_engines.rs` — 6 / 6 passed)

All 6 tests spawn the real `throne-core.exe` daemon over framed IPC v1 (`--engine-dir $THRONE_TEST_ENGINES`) and run 100% deterministically against local loopback HTTP/SOCKS5/HTTP-CONNECT/UDP-DNS mock servers:

| # | Test Name | Verified Behavior | Result |
|---|---|---|---|
| 1 | `live_sing_box_proxy_flow_and_stats` | Import SOCKS5 profile → `Validate` → `Start` → 3 real HTTP GETs via `sing-box.exe` → verify upstream SOCKS5 & target counters, periodic `Event::Stats`, `Stats` RAM telemetry, persisted SQLite `Traffic` rows → `Stop` → verify port closed & zero child orphans | PASS |
| 2 | `live_xray_bridge_and_sing_box_flow` | Save Xray-native SOCKS profile → `Start` → assert **both** `sing-box.exe` and `xray.exe` child PIDs exist → real HTTP traffic traverses `client → sing-box → authenticated bridge → xray → upstream SOCKS5 → target` → verify `Event::Stats` → `Stop` → assert both PIDs exit | PASS |
| 3 | `live_routing_exceptions_and_local_srs_ruleset` | Compile binary `.srs` with `sing-box rule-set compile` → `InstallRuleSet` → save route (`Reject` via `.srs`, `direct.test → DIRECT`, default `PROXY`) → add dynamic exception (`C::Exceptions` for `excepted.test`, verified with `C::Explain`) → verify blocked domain hits neither target nor proxy, `direct.test` & `excepted.test` bypass proxy, and `proxied.test` routes through mock proxy | PASS |
| 4 | `live_proxy_chain_two_hop_detour` | Save 2 SOCKS5 hops + `chain` profile `[hop1, hop2]` → `Start` → real HTTP requests verify traffic passes through both entry `hop1` and exit `hop2` counters (`>= 2` each) | PASS |
| 5 | `live_latency_probe_and_autoselector_ranking` | Real `TestKind::Url` probes through ephemeral `sing-box.exe` verify `CONNECT` delivery & 220ms delay → `TestKind::Tcp` marks reachable vs closed port → `SelectorPlan` excludes dead port (`SkipReason::Unavailable`) → live `AutoSelector` pins `fast_id`, switches live to `slow_id` via `C::Select` (verified by both hit counters and RTT differential), switches back to `automatic`, runs `C::Recheck`, verifies `SelectorHistory` | PASS |
| 6 | `live_crash_kill_cleans_up_child_engine_pids` | Start Xray-backed connection (spawning both `sing-box.exe` and `xray.exe`) → record exact child PIDs → hard `kill()` `throne-core.exe` without `Stop`/`Shutdown` → verify Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) terminates both engine PIDs and closes the mixed port within 5s | PASS |

---

## 4. Linux Cross-Compilation Verification (`x86_64-unknown-linux-gnu`)

Verified all 11 workspace crates under `--target x86_64-unknown-linux-gnu --all-targets` using `rust-std` for `x86_64-unknown-linux-gnu`, `zig cc -target x86_64-linux-gnu`, and Linux OpenSSL development headers:

- `cargo check --locked --workspace --target x86_64-unknown-linux-gnu --all-targets`: **PASS (0 errors, 0 warnings)**
- `cargo clippy --locked --workspace --target x86_64-unknown-linux-gnu --all-targets -- -D warnings`: **PASS (0 errors, 0 warnings)**

### Issues Found & Fixed During Verification

1. **Linux-only Clippy failure (`rust-core/crates/throne-sys/src/sockets.rs:148`)**:
   - Rust 1.100 Clippy flagged `ip.octets().chunks_exact(4)` inside the `#[cfg(target_os = "linux")]` `/proc/net/tcp6` socket-ownership parser with `clippy::chunks-exact-to-as-chunks` under `-D warnings`.
   - Replaced with `ip.octets().as_chunks::<4>().0.iter()` (safe under MSRV 1.89) and re-verified zero warnings on both Linux and Windows.
2. **Linux-only `dead_code` in `live_engines.rs`**:
   - Guarded `Ui::pid(&self)` with `#[cfg(windows)]` so `--all-targets` passes `-D warnings` cleanly on Linux CI runners.
3. **`sing-box` 1.13 `default_domain_resolver` vs `dns.answers` behavior note**:
   - Observed with live `sing-box.exe`: when `route.default_domain_resolver` points to a server tag (`"dns-direct"`), direct outbound lookups query that server directly without evaluating `dns.rules` unless an explicit `Action::Resolve` route rule matches first. `dns.answers` predefined rules apply to `dns-in` / `hijack-dns` queries and routes using `Action::Resolve`.

---

## 5. Measured RAM & CPU Footprint (Release Build)

Measured on Windows x86_64 using release `throne-core.exe` (`7.74 MiB`, `stats = true`) paired with real `sing-box.exe` and `xray.exe`.
- **Idle window**: 2.0s steady-state after connection established.
- **Local loopback load**: 160 sequential HTTP GET requests × 256 KiB = **40.01 MiB** transferred through the live proxy chain on `127.0.0.1`.

### Mode 1: `sing-box` Direct SOCKS5 Outbound (40.01 MiB in 2.75s, 14.6 MiB/s)

| Process | Disconnected Idle WS / Private | Connected Idle WS / Private | Connected Idle CPU | Under Load WS / Private | Under Load CPU (CPU ms) |
|---|---:|---:|---:|---:|---:|
| `throne-core.exe` | `16.12 / 1.64 MiB` | `17.01 / 2.06 MiB` | `0.00%` | `17.01 / 2.06 MiB` | `0.0% (0 ms)` |
| `sing-box.exe` | — | `29.45 / 54.16 MiB` | `0.00%` | `35.55 / 58.99 MiB` | `36.4% (1000 ms)` |

### Mode 2: `sing-box` + `xray` Authenticated Loopback Bridge (40.01 MiB in 2.96s, 13.5 MiB/s)

| Process | Disconnected Idle WS / Private | Connected Idle WS / Private | Connected Idle CPU | Under Load WS / Private | Under Load CPU (CPU ms) |
|---|---:|---:|---:|---:|---:|
| `throne-core.exe` | `10.14 / 1.61 MiB` | `11.92 / 2.04 MiB` | `0.00%` | `11.94 / 2.04 MiB` | `0.0% (0 ms)` |
| `sing-box.exe` | — | `29.53 / 54.05 MiB` | `0.00%` | `35.84 / 59.06 MiB` | `42.2% (1250 ms)` |
| `xray.exe` | — | `22.63 / 52.06 MiB` | `0.00%` | `25.66 / 54.49 MiB` | `20.1% (594 ms)` |

Key takeaways:
- `throne-core.exe` stays under **2.1 MiB private RAM** and **~0% CPU** even during sustained 40 MiB proxy transfers, confirming zero data-plane overhead.
- Idle CPU for all three processes (`throne-core`, `sing-box`, `xray`) is **0.00%**.

---

## 6. Manual Verification Checklist (TUN + UAC + Real External VPN Server)

Because automated tests run unprivileged and strictly on loopback, complete this manual checklist on a Windows test machine before cutting a release:

### Pre-flight
- [ ] Record baseline Windows proxy & DNS settings:
  ```powershell
  reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" | Select-String "Proxy|AutoConfig"
  Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object ServerAddresses
  Get-NetAdapter | Select-Object Name, Status, InterfaceDescription
  ```
- [ ] Verify no stale `sing-box.exe`, `xray.exe`, or `throne-core.exe` processes exist in Task Manager.
- [ ] Prepare a real remote VPN test profile (e.g., VLESS+Reality or Trojan+TLS) and an Xray-only profile (e.g., VLESS+XHTTP).

### A. System Proxy Mode (Unprivileged)
- [ ] Launch ThroneNext as a standard user (no UAC prompt expected).
- [ ] Import the remote VPN profile, run URL Latency Test, confirm realistic RTT (ms) is displayed and saved.
- [ ] Connect with **System Proxy ON, TUN OFF**.
- [ ] Confirm `ProxyEnable = 0x1` and `ProxyServer` points to `127.0.0.1:<mixed_port>` with bypass entries intact.
- [ ] Open a browser (or `curl.exe -x http://127.0.0.1:<port> https://ifconfig.me`) and verify exit IP matches the VPN server.
- [ ] Verify live upload/download speed and total counters increment in UI and `Connections` table populates.
- [ ] Disconnect and verify `ProxyEnable` returns to `0x0` (exact pre-flight state) and `sing-box.exe` exits.

### B. TUN Mode + UAC Elevation
- [ ] Enable **TUN** in UI and attempt to connect from a standard user session → verify UAC elevation prompt appears cleanly (or `PermissionDenied` is surfaced gracefully if cancelled).
- [ ] Approve UAC elevation and connect with **TUN ON** (and optionally **System DNS ON**).
- [ ] Verify a WinTUN adapter appears in `Get-NetAdapter` (`Status = Up`) with the configured private IPv4/MTU (`172.19.0.1/30`, MTU `9000` or configured value).
- [ ] Verify non-proxy-aware traffic (e.g., `curl.exe --noproxy '*' https://ifconfig.me` and UDP/DNS queries) routes through the VPN server with no DNS leaks (`https://dnsleaktest.com`).
- [ ] Verify a direct-exception domain bypasses the VPN (returns local ISP IP) while default traffic exits via the VPN server.
- [ ] Verify Xray-backed profile works under TUN mode (both `sing-box.exe` and `xray.exe` active).

### C. Crash Recovery & Teardown Safety
- [ ] While connected in **System Proxy ON** mode, kill `throne-core.exe` via Task Manager (`End Task`).
- [ ] Confirm within 3 seconds that:
  - `sing-box.exe` (and `xray.exe` if running) are automatically terminated by the Windows Job Object.
  - The watch helper restores Windows WinINet proxy settings to pre-flight state (`ProxyEnable = 0x0`).
- [ ] While connected in **TUN ON** mode, kill `throne-core.exe` via Task Manager and confirm the WinTUN adapter disappears, default route returns to the physical adapter, and normal internet connectivity works immediately.
- [ ] Re-launch ThroneNext after the simulated crash and verify `recovery_pending` is `false` (or recovers cleanly on startup) and normal connections work again.
