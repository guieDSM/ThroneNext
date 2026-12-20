use super::*;
use ipnet::IpNet;
use serde_json::json;
use std::collections::HashSet;
use throne_model::*;
use uuid::Uuid;

pub fn protocol(name: &str) -> Result<Protocol> {
    serde_json::from_value(Value::String(name.to_ascii_lowercase())).map_err(|_| Error::Unsupported)
}

pub fn validate_group(g: &Group) -> Result<()> {
    text(&g.name, 256)?;
    if let Some(url) = &g.subscription {
        remote_url(&url.0)?;
    }
    if let Some(hwid) = &g.hwid {
        text(&hwid.0, 128)?;
        if !hwid.0.is_ascii() || g.subscription.is_none() {
            return Err(Error::InvalidInput);
        }
    }
    if g.front.is_some_and(|id| id < 0)
        || g.landing.is_some_and(|id| id < 0)
        || (g.front.is_some() && g.front == g.landing)
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

pub fn endpoint(p: &Profile) -> Option<(&str, u16)> {
    let v = &p.settings;
    let (v, s, k) = match p.kind {
        Protocol::Xray => {
            let s = &v["settings"];
            let node = if s.get("vnext").is_some() {
                &s["vnext"][0]
            } else if s.get("servers").is_some() {
                &s["servers"][0]
            } else {
                s
            };
            (node, "address", "port")
        }
        Protocol::Wireguard => (&v["peers"][0], "address", "port"),
        _ => (v, "server", "server_port"),
    };
    Some((v[s].as_str()?, port(v, k).ok()?))
}

fn tls(v: &Value) -> Result<()> {
    object(
        v,
        "enabled disable_sni server_name insecure alpn min_version max_version cipher_suites curve_preferences certificate certificate_public_key_sha256 client_certificate client_key fragment fragment_fallback_delay record_fragment utls reality ech tls_tricks",
    )?;
    optional_fields(
        v,
        "enabled disable_sni insecure fragment record_fragment",
        Value::is_boolean,
    )?;
    if v["insecure"] == true {
        return Err(BAD);
    }
    optional_fields(v, "fragment_fallback_delay", duration)?;
    if let Some(tricks) = v.get("tls_tricks") {
        object(tricks, "mixedcase_sni")?;
        if !tricks["mixedcase_sni"].is_boolean() {
            return Err(BAD);
        }
    }
    if v["min_version"] == "1.3" && v["max_version"] == "1.2"
        || v.get("client_certificate").is_some() != v.get("client_key").is_some()
        || v.get("certificate_public_key_sha256").is_some_and(|x| {
            !x.as_array().is_some_and(|items| {
                !items.is_empty() && items.iter().all(|s| s.as_str().is_some_and(key32))
            })
        })
    {
        return Err(BAD);
    }
    if let Some(sni) = v.get("server_name") {
        host(sni.as_str().ok_or(BAD)?)?;
    }
    optional_fields(
        v,
        "alpn cipher_suites curve_preferences certificate certificate_public_key_sha256 client_certificate client_key",
        strings,
    )?;
    optional_fields(v, "min_version max_version", |v| {
        matches!(v.as_str(), Some("1.2" | "1.3"))
    })?;
    if let Some(u) = v.get("utls") {
        object(u, "enabled fingerprint")?;
        optional_fields(u, "enabled", Value::is_boolean)?;
        if !fingerprint(string(u, "fingerprint")?) {
            return Err(BAD);
        }
    }
    if let Some(r) = v.get("reality") {
        object(r, "enabled public_key short_id")?;
        let sid = r["short_id"].as_str().unwrap_or("");
        if r["enabled"] != true
            || !key32(string(r, "public_key")?)
            || sid.len() > 16
            || !sid.len().is_multiple_of(2)
            || !sid.bytes().all(|b| b.is_ascii_hexdigit())
            || v["utls"]["enabled"] != true
        {
            return Err(BAD);
        }
    }
    if let Some(e) = v.get("ech") {
        object(e, "enabled config query_server_name")?;
        if e["enabled"] != true
            || e.get("config")
                .is_some_and(|a| !strings(a) || a.as_array().is_none_or(Vec::is_empty))
        {
            return Err(BAD);
        }
        if let Some(name) = e.get("query_server_name") {
            domain(name.as_str().ok_or(BAD)?)?;
        }
    }
    Ok(())
}

pub(crate) fn fingerprint(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

fn transport(v: &Value) -> Result<()> {
    let allowed = match string(v, "type")? {
        "ws" => "type path headers max_early_data early_data_header_name",
        "http" => "type host path method headers idle_timeout ping_timeout",
        "httpupgrade" => "type host path headers",
        "grpc" => "type service_name idle_timeout ping_timeout permit_without_stream",
        "quic" => "type",
        _ => return Err(BAD),
    };
    object(v, allowed)?;
    optional_fields(
        v,
        "path method service_name early_data_header_name",
        Value::is_string,
    )?;
    optional_fields(v, "idle_timeout ping_timeout", duration)?;
    optional_fields(v, "method", |s| {
        s.as_str().is_some_and(|s| {
            s.len() <= 16 && !s.is_empty() && s.bytes().all(|b| b.is_ascii_uppercase())
        })
    })?;
    optional_fields(v, "early_data_header_name", |s| {
        s.as_str().is_some_and(|s| {
            s.len() <= 64
                && !s.is_empty()
                && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    })?;
    optional_fields(v, "max_early_data", |x| {
        x.as_u64().is_some_and(|n| n <= 65536)
    })?;
    optional_fields(v, "permit_without_stream", Value::is_boolean)?;
    optional_fields(v, "host", |x| x.is_string() || strings(x))?;
    if let Some(h) = v.get("headers") {
        headers(h)?;
    }
    Ok(())
}

fn ports(value: &Value) -> Result<()> {
    let ranges = value
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= 128)
        .ok_or(BAD)?;
    for range in ranges {
        let s = range.as_str().ok_or(BAD)?;
        let (a, b) = s.split_once([':', '-']).ok_or(BAD)?;
        let lo = a.parse::<u16>().map_err(|_| BAD)?;
        let hi = b.parse::<u16>().map_err(|_| BAD)?;
        if lo == 0 || hi < lo {
            return Err(BAD);
        }
    }
    Ok(())
}

fn wg_key(v: &mut Value) -> Result<()> {
    let key = decode64(v.as_str().ok_or(BAD)?).map_err(|_| BAD)?;
    if key.len() != 32 {
        return Err(BAD);
    }
    *v = Value::String(standard64(&key));
    Ok(())
}

fn numeric_range(v: &Value, max: u32) -> bool {
    if let Some(n) = v.as_u64() {
        return n <= u64::from(max);
    }
    let Some(s) = v.as_str() else { return false };
    let (a, b) = s.split_once('-').unwrap_or((s, s));
    match (a.parse::<u32>(), b.parse::<u32>()) {
        (Ok(a), Ok(b)) => a <= b && b <= max && s.bytes().all(|c| c.is_ascii_digit() || c == b'-'),
        _ => false,
    }
}

fn dial_fields(v: &Value, common: &str, fields: &str) -> Result<()> {
    const DIAL: &str = "tcp_fast_open tcp_multi_path udp_fragment connect_timeout tcp_keep_alive tcp_keep_alive_interval reuse_addr bind_interface inet4_bind_address inet6_bind_address";
    let m = v.as_object().ok_or(BAD)?;
    for k in m.keys() {
        if !DIAL
            .split_ascii_whitespace()
            .chain(common.split_ascii_whitespace())
            .chain(fields.split_ascii_whitespace())
            .any(|x| x == k)
        {
            return Err(BAD);
        }
    }
    if let Some(name) = v.get("bind_interface") {
        let name = text(name.as_str().ok_or(BAD)?, 256)?;
        if name.trim() != name
            || !name
                .chars()
                .all(|c| c.is_alphanumeric() || " ._()-#".contains(c))
            || matches!(name, "." | "..")
        {
            return Err(BAD);
        }
    }
    for (key, ipv4) in [("inet4_bind_address", true), ("inet6_bind_address", false)] {
        if let Some(addr) = v.get(key) {
            let s = addr.as_str().ok_or(BAD)?;
            let ip = s.parse::<std::net::IpAddr>().map_err(|_| BAD)?;
            if ip.is_ipv4() != ipv4 || ip.to_canonical().is_ipv4() != ipv4 {
                return Err(BAD);
            }
            host(s)?;
        }
    }
    optional_fields(
        v,
        "reuse_addr tcp_fast_open tcp_multi_path udp_fragment",
        Value::is_boolean,
    )?;
    optional_fields(
        v,
        "connect_timeout tcp_keep_alive tcp_keep_alive_interval",
        duration,
    )
}

fn wireguard(v: &Value) -> Result<()> {
    dial_fields(
        v,
        "",
        "type address private_key mtu peers system udp_timeout workers amnezia_wg",
    )?;
    if !key32(string(v, "private_key")?) || v["system"] == true {
        return Err(BAD);
    }
    optional_fields(v, "system", Value::is_boolean)?;
    optional_fields(v, "udp_timeout", duration)?;
    optional_fields(v, "mtu", |x| {
        x.as_u64().is_some_and(|n| (576..=9000).contains(&n))
    })?;
    optional_fields(v, "workers", |x| x.as_u64().is_some_and(|n| n <= 32))?;
    let nets = |v: &Value| -> Result<()> {
        for s in v
            .as_array()
            .filter(|a| !a.is_empty() && a.len() <= 128)
            .ok_or(BAD)?
        {
            s.as_str().ok_or(BAD)?.parse::<IpNet>().map_err(|_| BAD)?;
        }
        Ok(())
    };
    nets(&v["address"])?;
    for p in v["peers"]
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= 32)
        .ok_or(BAD)?
    {
        object(
            p,
            "address port public_key pre_shared_key allowed_ips reserved persistent_keepalive_interval",
        )?;
        host(string(p, "address")?)?;
        port(p, "port")?;
        if !key32(string(p, "public_key")?)
            || p.get("pre_shared_key").is_some() && !key32(string(p, "pre_shared_key")?)
        {
            return Err(BAD);
        }
        nets(&p["allowed_ips"])?;
        optional_fields(p, "reserved", |x| {
            x.as_array().is_some_and(|a| {
                a.len() == 3 && a.iter().all(|n| n.as_u64().is_some_and(|n| n <= 255))
            })
        })?;
        optional_fields(p, "persistent_keepalive_interval", |x| {
            numeric_range(x, 65535)
        })?;
    }
    if let Some(aw) = v.get("amnezia_wg") {
        for (k, x) in object(
            aw,
            "jc jmin jmax s1 s2 s3 s4 h1 h2 h3 h4 i1 i2 i3 i4 i5 header_protection_key content_padding_addition rekey_after_time rekey_timeout reject_after_time keepalive_timeout max_handshake_attempts",
        )? {
            let ok = match k.as_str() {
                "jc" => x.as_u64().is_some_and(|n| n <= 128),
                "jmin" | "jmax" | "s1" | "s2" | "s3" | "s4" => {
                    x.as_u64().is_some_and(|n| n <= 65535)
                }
                "i1" | "i2" | "i3" | "i4" | "i5" => x.as_str().is_some_and(|s| s.len() <= 1024),
                "header_protection_key" => x.as_str().is_some_and(key32),
                "max_handshake_attempts" => numeric_range(x, 256),
                "content_padding_addition" => numeric_range(x, 65535),
                _ => numeric_range(x, u32::MAX),
            };
            if !ok {
                return Err(BAD);
            }
        }
        if let (Some(min), Some(max)) = (aw["jmin"].as_u64(), aw["jmax"].as_u64())
            && min > max
        {
            return Err(BAD);
        }
    }
    Ok(())
}

fn sing(kind: Protocol, v: &Value) -> Result<()> {
    use Protocol::*;
    if v["type"] != kind.as_str() {
        return Err(BAD);
    }
    let fields = match kind {
        Direct => return dial_fields(v, "", "type"),
        Tailscale => {
            dial_fields(
                v,
                "",
                "type hostname auth_key ephemeral accept_routes exit_node exit_node_allow_lan_access",
            )?;
            optional_fields(
                v,
                "ephemeral accept_routes exit_node_allow_lan_access",
                Value::is_boolean,
            )?;
            optional_fields(v, "hostname auth_key exit_node", Value::is_string)?;
            for k in ["hostname", "exit_node"] {
                if v.get(k).is_some() {
                    host(string(v, k)?)?;
                }
            }
            if v["ephemeral"] != true
                || v["exit_node_allow_lan_access"] == true && v.get("exit_node").is_none()
            {
                return Err(BAD);
            }
            return Ok(());
        }
        Wireguard => return wireguard(v),
        Socks => "version username password udp_over_tcp",
        Http => "username password path headers tls",
        Shadowsocks => "method password plugin plugin_opts udp_over_tcp multiplex",
        Trojan => "password tls transport multiplex",
        Vmess => {
            "uuid security alter_id global_padding authenticated_length tls packet_encoding transport multiplex"
        }
        Vless => "uuid flow packet_encoding tls transport multiplex",
        Hysteria => {
            "up_mbps down_mbps obfs auth auth_str recv_window_conn recv_window disable_mtu_discovery tls server_ports hop_interval"
        }
        Hysteria2 => "up_mbps down_mbps obfs password tls server_ports hop_interval",
        Tuic => {
            "uuid password congestion_control udp_relay_mode udp_over_stream zero_rtt_handshake heartbeat tls"
        }
        Juicity => "uuid password tls",
        Anytls => "password tls idle_session_check_interval idle_session_timeout min_idle_session",
        Mieru => "username password transport server_ports multiplexing traffic_pattern",
        Naive => {
            "username password tls quic quic_congestion_control insecure_concurrency extra_headers udp_over_tcp"
        }
        Trusttunnel => "username password tls quic quic_congestion_control health_check",
        Shadowtls => "version password tls",
        Ssh => {
            "user password private_key private_key_passphrase host_key host_key_algorithms client_version"
        }
        _ => return Err(BAD),
    };
    dial_fields(v, "type server server_port network", fields)?;
    host(string(v, "server")?)?;
    if v.get("server_port").is_some() || v.get("server_ports").is_none() {
        port(v, "server_port")?;
    }
    if let Some(v) = v.get("server_ports") {
        ports(v)?;
    }
    optional_fields(
        v,
        "global_padding authenticated_length disable_mtu_discovery udp_over_stream zero_rtt_handshake quic health_check udp_over_tcp",
        Value::is_boolean,
    )?;
    optional_fields(v, "up_mbps down_mbps recv_window_conn recv_window", |x| {
        x.as_u64().is_some_and(|n| n <= 1_000_000_000)
    })?;
    optional_fields(v, "alter_id min_idle_session insecure_concurrency", |x| {
        x.as_u64().is_some_and(|n| n <= 256)
    })?;
    optional_fields(v, "network", |x| matches!(x.as_str(), Some("tcp" | "udp")))?;
    optional_fields(
        v,
        "heartbeat idle_session_check_interval idle_session_timeout hop_interval",
        duration,
    )?;
    optional_fields(v, "packet_encoding", |x| {
        matches!(x.as_str(), Some("" | "none" | "packetaddr" | "xudp"))
    })?;
    optional_fields(v, "udp_relay_mode", |x| {
        matches!(x.as_str(), Some("native" | "quic"))
    })?;
    optional_fields(v, "congestion_control quic_congestion_control", |x| {
        matches!(
            x.as_str(),
            Some("cubic" | "new_reno" | "bbr" | "bbr2" | "reno")
        )
    })?;
    if v["udp_over_stream"] == true && v.get("udp_relay_mode").is_some()
        || v["multiplex"]["enabled"] == true && v["udp_over_tcp"] == true
    {
        return Err(BAD);
    }
    optional_fields(
        v,
        "username password auth auth_str flow security user client_version private_key_passphrase method plugin plugin_opts path packet_encoding congestion_control udp_relay_mode heartbeat multiplexing traffic_pattern quic_congestion_control connect_timeout tcp_keep_alive tcp_keep_alive_interval idle_session_check_interval idle_session_timeout hop_interval",
        Value::is_string,
    )?;
    if let Some(h) = v.get("headers").or_else(|| v.get("extra_headers")) {
        headers(h)?;
    }
    if let Some(t) = v.get("tls") {
        tls(t)?;
    }
    if matches!(
        kind,
        Hysteria | Hysteria2 | Anytls | Juicity | Tuic | Trusttunnel | Naive | Shadowtls
    ) && v["tls"]["enabled"] != true
    {
        return Err(BAD);
    }
    if let Some(transport_data) = v.get("transport") {
        if kind == Mieru {
            if !matches!(transport_data.as_str(), Some("TCP" | "UDP")) {
                return Err(BAD);
            }
        } else {
            transport(transport_data)?;
        }
    }
    if let Some(m) = v.get("multiplex") {
        object(
            m,
            "enabled protocol max_connections min_streams max_streams padding",
        )?;
        optional_fields(m, "enabled padding", Value::is_boolean)?;
        optional_fields(m, "max_connections min_streams max_streams", |x| {
            x.as_u64().is_some_and(|n| n <= 4096)
        })?;
        optional_fields(m, "protocol", |x| {
            matches!(x.as_str(), Some("h2mux" | "smux" | "yamux"))
        })?;
    }
    if matches!(
        kind,
        Shadowsocks | Trojan | Hysteria2 | Tuic | Anytls | Trusttunnel | Mieru | Naive
    ) {
        string(v, "password")?;
    }
    if matches!(kind, Trusttunnel | Mieru | Naive) {
        string(v, "username")?;
    }
    if matches!(kind, Vless | Vmess | Juicity | Tuic) {
        Uuid::parse_str(string(v, "uuid")?).map_err(|_| BAD)?;
    }
    match kind {
        Socks => optional_fields(v, "version", |x| {
            matches!(x.as_str(), Some("4" | "4a" | "5"))
        })?,
        Shadowsocks => {
            string(v, "method")?;
            optional_fields(v, "plugin", |x| {
                matches!(x.as_str(), Some("obfs-local" | "v2ray-plugin"))
            })?;
            if let Some(opts) = v.get("plugin_opts") {
                let plugin = string(v, "plugin")?;
                let mut seen = HashSet::new();
                for option in opts
                    .as_str()
                    .ok_or(BAD)?
                    .split(';')
                    .filter(|s| !s.is_empty())
                {
                    let (key, val) = option.split_once('=').unwrap_or((option, ""));
                    let ok = match (plugin, key) {
                        ("obfs-local", "obfs") => matches!(val, "tls" | "http"),
                        ("obfs-local", "obfs-host") | ("v2ray-plugin", "host") => host(val).is_ok(),
                        ("v2ray-plugin", "path") => val.starts_with('/') && !val.contains('\\'),
                        ("v2ray-plugin", "mode") => matches!(val, "websocket" | "quic"),
                        ("v2ray-plugin", "tls" | "mux") => {
                            matches!(val, "" | "0" | "1" | "true" | "false")
                        }
                        _ => false,
                    };
                    if !ok || !seen.insert(key) {
                        return Err(BAD);
                    }
                }
            }
        }
        Hysteria2 => {
            if let Some(obfs) = v.get("obfs") {
                object(obfs, "type password")?;
                if obfs["type"] != "salamander" {
                    return Err(BAD);
                }
                string(obfs, "password")?;
            }
        }
        Hysteria => {
            optional_fields(v, "obfs", Value::is_string)?;
            if v.get("auth").is_some() && v.get("auth_str").is_some() {
                return Err(BAD);
            }
        }
        Vless => optional_fields(v, "flow", |x| {
            matches!(x.as_str(), Some("" | "xtls-rprx-vision"))
        })?,
        Vmess => optional_fields(v, "security", |x| {
            matches!(
                x.as_str(),
                Some(
                    "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none" | "zero" | "aes-128-cfb"
                )
            )
        })?,
        Shadowtls => {
            let version = v["version"]
                .as_u64()
                .filter(|n| (1..=3).contains(n))
                .ok_or(BAD)?;
            if version >= 2 {
                string(v, "password")?;
            }
        }
        Ssh => {
            string(v, "user")?;
            optional_fields(v, "host_key host_key_algorithms private_key", strings)?;
            if v.get("private_key").is_none() {
                string(v, "password")?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn tree(v: &Value, depth: usize) -> Result<()> {
    if depth > 16 {
        return Err(Error::LimitExceeded);
    }
    match v {
        Value::Array(a) => {
            if a.len() > 4096 {
                return Err(Error::LimitExceeded);
            }
            for v in a {
                tree(v, depth + 1)?;
            }
        }
        Value::Object(m) => {
            if m.len() > 128 {
                return Err(Error::LimitExceeded);
            }
            for (k, v) in m {
                text(k, 128)?;
                tree(v, depth + 1)?;
            }
        }
        Value::String(s) if !s.is_empty() => {
            text(s, 8192)?;
        }
        Value::Null => return Err(BAD),
        _ => {}
    }
    Ok(())
}

/// Full documents are limited to client-side outbounds and a safe default.
/// The application always owns listeners, file access, logging and DNS.
fn full(v: &Value, xray: bool) -> Result<()> {
    object(
        v,
        if xray {
            "outbounds routing"
        } else {
            "outbounds route"
        },
    )?;
    let items = v["outbounds"]
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= 128)
        .ok_or(BAD)?;
    let mut seen = HashSet::new();
    let mut groups = Vec::new();
    for item in items {
        let tag = string(item, "tag")?;
        if tag.len() > 128 || !seen.insert(tag) {
            return Err(BAD);
        }
        let mut ob = item.clone();
        ob.as_object_mut().ok_or(BAD)?.remove("tag");
        if xray {
            super::xray::validate(&ob)?;
        } else if matches!(ob["type"].as_str(), Some("selector" | "urltest")) {
            object(
                &ob,
                "type outbounds default url interval tolerance idle_timeout interrupt_exist_connections",
            )?;
            if !strings(&ob["outbounds"]) {
                return Err(BAD);
            }
            if let Some(url) = ob.get("url") {
                remote_url(url.as_str().ok_or(BAD)?)?;
            }
            optional_fields(&ob, "interval idle_timeout", duration)?;
            optional_fields(&ob, "tolerance", |x| x.as_u64().is_some_and(|n| n <= 65535))?;
            optional_fields(&ob, "interrupt_exist_connections", Value::is_boolean)?;
            groups.push(item);
        } else {
            let kind = protocol(string(&ob, "type")?)?;
            if matches!(kind, Protocol::Wireguard | Protocol::Tailscale) {
                return Err(BAD);
            }
            sing(kind, &ob)?;
        }
    }
    for g in &groups {
        let nodes = g["outbounds"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or(BAD)?;
        if nodes.iter().any(|n| {
            !n.as_str().is_some_and(|s| seen.contains(s))
                || groups.iter().any(|other| other["tag"] == *n)
        }) || g.get("default").is_some_and(|d| !nodes.contains(d))
        {
            return Err(BAD);
        }
    }
    if let Some(route) = v.get("route") {
        object(route, "final")?;
        if !seen.contains(string(route, "final")?) {
            return Err(BAD);
        }
    }
    if let Some(route) = v.get("routing") {
        object(route, "rules domainStrategy")?;
        optional_fields(route, "domainStrategy", |s| {
            matches!(s.as_str(), Some("AsIs" | "IPIfNonMatch" | "IPOnDemand"))
        })?;
        for rule in route["rules"].as_array().ok_or(BAD)? {
            object(rule, "type domain ip port network outboundTag")?;
            if !seen.contains(string(rule, "outboundTag")?) {
                return Err(BAD);
            }
            optional_fields(rule, "domain ip", strings)?;
            for k in ["domain", "ip"] {
                if let Some(list) = rule[k].as_array() {
                    for s in list {
                        let s = s.as_str().ok_or(BAD)?;
                        if s.contains(['/', '\\']) && s.parse::<IpNet>().is_err()
                            || s.starts_with("ext:")
                            || s.starts_with("ext-")
                        {
                            return Err(BAD);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn normalize(p: &mut Profile) -> Result<()> {
    text(&p.name, 256)?;
    if serde_json::to_vec(&p.settings).map_err(|_| BAD)?.len() > MAX_PROFILE {
        return Err(Error::LimitExceeded);
    }
    if p.kind == Protocol::Autoselector
        && let Some(m) = p.settings.as_object_mut()
        && m.get("pinned_id").is_some_and(Value::is_null)
    {
        m.remove("pinned_id");
    }
    tree(&p.settings, 0)?;
    let v = &mut p.settings;
    if let Some(map) = v.as_object_mut() {
        map.remove("tag");
    }
    match p.kind {
        Protocol::Xray => super::xray::validate(v),
        Protocol::SingConfig | Protocol::XrayConfig => full(v, p.kind == Protocol::XrayConfig),
        Protocol::Chain => {
            object(v, "type list")?;
            if v["type"] != "chain" {
                return Err(BAD);
            }
            let ids = v["list"]
                .as_array()
                .filter(|a| !a.is_empty() && a.len() <= 16)
                .ok_or(BAD)?;
            let mut seen = HashSet::new();
            if ids
                .iter()
                .any(|n| !n.as_i64().is_some_and(|id| id >= 0 && seen.insert(id)))
            {
                return Err(BAD);
            }
            Ok(())
        }
        Protocol::Autoselector => {
            let sel: Selector = serde_json::from_value(v.clone()).map_err(|_| BAD)?;
            if sel.gid < 0
                || !(1..=3000).contains(&sel.pool_cap)
                || !(1..=512).contains(&sel.build_limit)
                || sel.build_limit > sel.pool_cap
                || !(10..=86400).contains(&sel.interval_sec)
                || !(10..=86400).contains(&sel.bench_interval_sec)
                || !(3..=86400).contains(&sel.watch_interval_sec)
                || !(5..=86400).contains(&sel.balance_interval_sec)
                || !(1..=512).contains(&sel.active_size)
                || !(1..=512).contains(&sel.expected)
                || !(1..=100).contains(&sel.sampling)
                || sel.dial_retries > 16
                || sel.max_rtt_ms > 60000
                || sel.result_validity_mins > 525600
                || sel.mode == SelectorMode::Urltest
                    && (sel.balance || !sel.connectivity_url.is_empty() || sel.max_rtt_ms != 0)
                || sel.pinned_id.is_some_and(|id| id < 0)
            {
                return Err(BAD);
            }
            if !sel.name_filter.is_empty() {
                throne_routing::regex(&sel.name_filter)?;
            }
            if !sel.test_url.is_empty() {
                remote_url(&sel.test_url)?;
            }
            if !sel.connectivity_url.is_empty() {
                remote_url(&sel.connectivity_url)?;
            }
            if !sel.country_filter.is_empty()
                && sel.country_filter.split(',').any(|s| {
                    s.trim().len() != 2 || !s.trim().bytes().all(|b| b.is_ascii_alphabetic())
                })
            {
                return Err(BAD);
            }
            Ok(())
        }
        kind => {
            if let Some(server) = v.get_mut("server") {
                *server = json!(host(server.as_str().ok_or(BAD)?)?);
            }
            if kind == Protocol::Wireguard {
                let map = v.as_object_mut().ok_or(BAD)?;
                if let Some(n) = map.remove("worker_count")
                    && map.insert("workers".into(), n).is_some()
                {
                    return Err(BAD);
                }
                wg_key(map.get_mut("private_key").ok_or(BAD)?)?;
                let peers = v["peers"].as_array_mut().ok_or(BAD)?;
                for peer in peers {
                    if let Some(m) = peer.as_object_mut() {
                        wg_key(m.get_mut("public_key").ok_or(BAD)?)?;
                        if let Some(key) = m.get_mut("pre_shared_key") {
                            wg_key(key)?;
                        }
                        m.entry("allowed_ips")
                            .or_insert_with(|| json!(["0.0.0.0/0", "::/0"]));
                    }
                }
            }
            if kind == Protocol::Tailscale
                && let Some(m) = v.as_object_mut()
            {
                m.entry("ephemeral").or_insert(true.into());
            }
            sing(kind, v)
        }
    }
}

/// Read a single engine outbound, normalized profile or legacy custom wrapper.
pub fn from_value(mut v: Value) -> Result<Profile> {
    if v.get("kind").is_some() && v.get("settings").is_some() {
        let mut p: Profile = serde_json::from_value(v).map_err(|_| BAD)?;
        normalize(&mut p)?;
        return Ok(p);
    }
    let name = v
        .get("tag")
        .or_else(|| v.get("name"))
        .or_else(|| v.get("remarks"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if v["type"] == "custom" {
        object(&v, "type subtype config name")?;
        v = strict_json(v["config"].as_str().ok_or(BAD)?.as_bytes(), MAX_PROFILE)?;
    }
    let kind = if v.get("protocol").is_some() {
        Protocol::Xray
    } else if let Some(list) = v["outbounds"].as_array() {
        if list.first().is_some_and(|ob| ob.get("protocol").is_some()) {
            Protocol::XrayConfig
        } else {
            Protocol::SingConfig
        }
    } else {
        protocol(string(&v, "type")?)?
    };
    let m = v.as_object_mut().ok_or(BAD)?;
    m.remove("name");
    m.remove("tag");
    m.remove("remarks");
    if kind == Protocol::Autoselector {
        m.remove("type");
    }
    let mut p = Profile {
        name: String::new(),
        kind,
        settings: v,
    };
    p.name = name.unwrap_or_else(|| {
        endpoint(&p).map_or_else(|| kind.as_str().to_owned(), |(s, _)| s.to_owned())
    });
    normalize(&mut p)?;
    Ok(p)
}
