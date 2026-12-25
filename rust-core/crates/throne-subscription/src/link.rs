use crate::{BAD, profile, wireguard};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use std::cell::Cell;
use std::collections::BTreeMap;
use throne_config::from_value;
use throne_model::*;
use url::Url;

pub(super) fn decode(s: &str) -> Result<String> {
    let raw = s.as_bytes();
    for (i, byte) in raw.iter().enumerate() {
        if *byte == b'%'
            && !raw
                .get(i + 1..i + 3)
                .is_some_and(|v| v.iter().all(u8::is_ascii_hexdigit))
        {
            return Err(BAD);
        }
    }
    let decoded = percent_decode_str(s).decode_utf8().map_err(|_| BAD)?;
    if decoded.chars().any(char::is_control) {
        return Err(BAD);
    }
    Ok(decoded.into_owned())
}

#[derive(Default)]
struct Field {
    read: Cell<bool>,
    values: Vec<String>,
}

#[derive(Default)]
pub(super) struct Query(BTreeMap<String, Field>);
impl Query {
    fn parse(raw: &str, repeat: bool) -> Result<Self> {
        let mut result = Self::default();
        for pair in raw.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let k = decode(k)?;
            if k.len() > 64 || k.is_empty() || result.0.len() >= 128 {
                return Err(BAD);
            }
            let multi = repeat && matches!(k.as_str(), "port" | "protocol");
            let values = &mut result.0.entry(k).or_default().values;
            if (!values.is_empty() && !multi) || values.len() >= 128 {
                return Err(BAD);
            }
            values.push(decode(v)?);
        }
        Ok(result)
    }
    fn insert(&mut self, key: &str, value: &str) -> Result<()> {
        let f = self.0.entry(key.to_owned()).or_default();
        if !f.values.is_empty() {
            return Err(BAD);
        }
        f.values.push(value.to_owned());
        Ok(())
    }
    fn all(&self, k: &str) -> Option<&[String]> {
        let f = self.0.get(k)?;
        f.read.set(true);
        Some(&f.values)
    }
    pub(super) fn get(&self, k: &str) -> Option<&str> {
        self.all(k)?.first().map(String::as_str)
    }
    fn first(&self, keys: &[&str]) -> Option<&str> {
        keys.iter().find_map(|k| self.get(k))
    }
    pub(super) fn flag(&self, k: &str) -> Result<bool> {
        match self.get(k) {
            None | Some("0" | "false" | "") => Ok(false),
            Some("1" | "true") => Ok(true),
            _ => Err(BAD),
        }
    }
    pub(super) fn put(&self, k: &str, name: &str, v: &mut Value) {
        if let Some(s) = self.get(k).filter(|s| !s.is_empty()) {
            v[name] = json!(s);
        }
    }
    pub(super) fn number(&self, k: &str, name: &str, v: &mut Value) -> Result<()> {
        if let Some(s) = self.get(k) {
            v[name] = json!(s.parse::<u32>().map_err(|_| BAD)?);
        }
        Ok(())
    }
}

fn url_base(s: &str) -> Result<Url> {
    let authority = s
        .split_once("://")
        .ok_or(BAD)?
        .1
        .split(['/', '?', '#'])
        .next()
        .ok_or(BAD)?;
    if s.contains('\\')
        || s.chars().any(char::is_whitespace)
        || authority.is_empty()
        || authority.matches('@').count() > 1
        || authority.ends_with(':')
    {
        return Err(BAD);
    }
    Url::parse(s).map_err(|_| BAD)
}

pub fn parse_link(raw: &str) -> Result<Profile> {
    text(raw, MAX_PROFILE * 2)?;
    let (scheme, payload) = raw.split_once("://").ok_or(BAD)?;
    let lower = scheme.to_ascii_lowercase();
    let scheme = lower.as_str();
    match scheme {
        "throne" | "json" => {
            let encoded = if scheme == "throne" {
                let (op, s) = payload.split_once('/').ok_or(BAD)?;
                if !op.eq_ignore_ascii_case("add") {
                    return Err(BAD);
                }
                s
            } else {
                payload.split_once('#').ok_or(BAD)?.1
            };
            let v = strict_json(&decode64(encoded)?, MAX_PROFILE)?;
            return from_value(v);
        }
        "vmess" if !payload.contains('@') => return vmess(payload),
        "ss" if !payload
            .split(['?', '#'])
            .next()
            .is_some_and(|s| s.contains('@')) =>
        {
            let (s, suffix) = payload.split_at(payload.find(['?', '#']).unwrap_or(payload.len()));
            let decoded = String::from_utf8(decode64(s.trim_end_matches('/'))?).map_err(|_| BAD)?;
            let (credentials, authority) = decoded.rsplit_once('@').ok_or(BAD)?;
            if !credentials.contains(':') || authority.contains(['#', '?', '/', '@']) {
                return Err(BAD);
            }
            let encoded = encode64(credentials.as_bytes());
            return standard("ss", &format!("ss://{encoded}@{authority}{suffix}"));
        }
        _ => {}
    }
    standard(scheme, raw)
}

fn standard(scheme: &str, raw: &str) -> Result<Profile> {
    let (url, ranges) = if matches!(scheme, "hy2" | "hysteria" | "hysteria2") {
        with_ranges(raw)?
    } else {
        (url_base(raw)?, None)
    };
    if !matches!(url.path(), "" | "/") {
        return Err(BAD);
    }
    let mut q = Query::parse(url.query().unwrap_or(""), scheme == "mierus")?;
    if let Some(ranges) = ranges {
        q.insert("mport", ranges)?;
    }
    let profile = fields(scheme, &url, &q)?;
    // A new transport option must be understood before accepting a link. This
    // also rejects conflicting aliases that would otherwise shadow one another.
    if q.0.values().any(|v| !v.read.get()) {
        return Err(BAD);
    }
    Ok(profile)
}

fn with_ranges(raw: &str) -> Result<(Url, Option<&str>)> {
    let (_, payload) = raw.split_once("://").ok_or(BAD)?;
    let authority = payload.split(['/', '?', '#']).next().ok_or(BAD)?;
    if let Some((_, ports)) = authority
        .rsplit_once('@')
        .map_or(authority, |(_, a)| a)
        .rsplit_once(':')
        && ports.contains(['-', ','])
    {
        if !ports
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b','))
        {
            return Err(BAD);
        }
        let first = ports.split(['-', ',']).next().ok_or(BAD)?;
        let end = raw.len() - payload.len() + authority.len();
        let url = url_base(&format!(
            "{}{first}{}",
            &raw[..end - ports.len()],
            &raw[end..]
        ))?;
        return Ok((url, Some(ports)));
    }
    Ok((url_base(raw)?, None))
}

fn fields(scheme: &str, url: &Url, q: &Query) -> Result<Profile> {
    for k in [
        "allowInsecure",
        "allow_insecure",
        "insecure",
        "skip-cert-verify",
        "tls_insecure",
    ] {
        if q.flag(k)? {
            return Err(BAD);
        }
    }
    let user = decode(url.username())?;
    let pass = url.password().map(decode).transpose()?.unwrap_or_default();
    let joined = if pass.is_empty() {
        user.clone()
    } else {
        format!("{user}:{pass}")
    };
    let name = url.fragment().map(decode).transpose()?;
    let server = host(url.host_str().ok_or(BAD)?)?;
    if scheme == "ts" {
        if server != "tailscale"
            || !joined.is_empty()
            || url.port().is_some()
            || (q.get("ephemeral").is_some() && !q.flag("ephemeral")?)
        {
            return Err(BAD);
        }
        let mut v = json!({"type":"tailscale","ephemeral":true});
        for key in ["auth_key", "hostname", "exit_node"] {
            q.put(key, key, &mut v);
        }
        for key in ["accept_routes", "exit_node_allow_lan_access"] {
            if q.get(key).is_some() {
                v[key] = q.flag(key)?.into();
            }
        }
        return profile(v, name);
    }
    let port = url
        .port_or_known_default()
        .or(match scheme {
            "ssh" => Some(22),
            "hy2" | "hysteria" | "hysteria2" | "tt" | "juicity" | "tuic" | "shadowtls"
            | "anytls" | "naive+https" | "naive+quic" | "vless" | "vmess" | "trojan" => Some(443),
            "mierus" => Some(1),
            _ => None,
        })
        .filter(|p| *p != 0)
        .ok_or(BAD)?;
    if scheme == "wg" || scheme == "wireguard" {
        if !pass.is_empty() || !user.is_empty() && q.get("private_key").is_some() {
            return Err(BAD);
        }
        return wireguard::link(q, &server, port, &user, name);
    }
    let kind = match scheme {
        "ss" => "shadowsocks",
        "socks" | "socks4" | "socks4a" | "socks5" => "socks",
        "https" => "http",
        "hy2" => "hysteria2",
        "naive+quic" | "naive+https" => "naive",
        "tt" => "trusttunnel",
        "mierus" => "mieru",
        "http" | "vmess" | "vless" | "trojan" | "tuic" | "anytls" | "ssh" | "hysteria"
        | "hysteria2" | "juicity" | "shadowtls" => scheme,
        _ => return Err(Error::Unsupported),
    };
    let network = if matches!(kind, "vless" | "vmess" | "trojan") {
        q.get("type").unwrap_or("tcp")
    } else {
        "tcp"
    };
    let implicit_tls = matches!(
        kind,
        "juicity"
            | "tuic"
            | "naive"
            | "trusttunnel"
            | "hysteria"
            | "hysteria2"
            | "anytls"
            | "shadowtls"
    ) || scheme == "https";
    let security = q
        .get("security")
        .unwrap_or(if implicit_tls || kind == "trojan" {
            "tls"
        } else {
            "none"
        });
    if implicit_tls && security != "tls"
        || !matches!(security, "" | "none" | "tls" | "reality")
        || matches!(kind, "vless" | "vmess") && !pass.is_empty()
        || kind == "hysteria" && !joined.is_empty()
    {
        return Err(BAD);
    }
    if kind == "vless"
        && (matches!(network, "xhttp" | "splithttp")
            || q.get("extra").is_some()
            || !matches!(q.get("encryption"), None | Some("" | "none")))
    {
        return xray(q, &server, port, &user, network, security, name);
    }
    let mut v = json!({"type":kind,"server":server,"server_port":port});
    match kind {
        "socks" | "http" | "trusttunnel" | "naive" | "mieru" => {
            if kind == "socks" {
                let version = q.get("version").unwrap_or(match scheme {
                    "socks4" => "4",
                    "socks4a" => "4a",
                    _ => "5",
                });
                v["version"] = json!(version);
            }
            let creds = if pass.is_empty() && matches!(kind, "socks" | "http") && !user.is_empty() {
                decode64(&user)
                    .ok()
                    .and_then(|v| String::from_utf8(v).ok())
                    .filter(|s| s.contains(':'))
            } else {
                None
            };
            let (username, password) = creds
                .as_deref()
                .and_then(|s| s.split_once(':'))
                .unwrap_or((&user, &pass));
            if !username.is_empty() {
                v["username"] = json!(username);
            }
            if !password.is_empty() {
                v["password"] = json!(password);
            }
            if kind == "http" {
                q.put("path", "path", &mut v);
                if let Some(headers) = q.get("headers") {
                    v["headers"] = parse_headers(headers, ',')?;
                }
            }
            if matches!(kind, "socks" | "naive") && q.flag("uot")? {
                v["udp_over_tcp"] = true.into();
            }
            if kind == "mieru" {
                let mut ranges = Vec::new();
                v.as_object_mut().unwrap().remove("server_port");
                for s in q.all("port").ok_or(BAD)? {
                    if s.contains('-') {
                        ranges.push(s.clone());
                    } else if v.get("server_port").is_none() {
                        v["server_port"] = json!(s.parse::<u16>().map_err(|_| BAD)?);
                    } else {
                        ranges.push(format!("{s}-{s}"));
                    }
                }
                if !ranges.is_empty() {
                    v["server_ports"] = json!(ranges);
                }
                let protocol = q.get("protocol").unwrap_or("TCP").to_ascii_uppercase();
                if q.all("protocol")
                    .is_some_and(|list| list.iter().any(|p| !p.eq_ignore_ascii_case(&protocol)))
                {
                    return Err(BAD);
                }
                v["transport"] = json!(protocol);
                q.put("multiplexing", "multiplexing", &mut v);
                q.put("traffic-pattern", "traffic_pattern", &mut v);
            }
            if matches!(kind, "naive" | "trusttunnel") {
                if scheme == "naive+quic"
                    || (kind == "trusttunnel" && q.get("congestion_control").is_some())
                {
                    v["quic"] = true.into();
                    q.put("congestion_control", "quic_congestion_control", &mut v);
                }
                if kind == "trusttunnel" && q.flag("health_check")? {
                    v["health_check"] = true.into();
                }
            }
        }
        "shadowsocks" => {
            let auth = if url.password().is_none() {
                String::from_utf8(decode64(&user)?).map_err(|_| BAD)?
            } else {
                joined
            };
            let (method, password) = auth.split_once(':').ok_or(BAD)?;
            v["method"] = json!(method);
            v["password"] = json!(password);
            if let Some(plugin) = q.get("plugin") {
                let (key, opts) = plugin.split_once(';').unwrap_or((plugin, ""));
                if !opts.is_empty() && q.get("plugin-opts").is_some() {
                    return Err(BAD);
                }
                v["plugin"] = json!(if key == "simple-obfs" {
                    "obfs-local"
                } else {
                    key
                });
                v["plugin_opts"] = json!(q.get("plugin-opts").unwrap_or(opts));
            }
            if q.flag("uot")? {
                v["udp_over_tcp"] = true.into();
            }
        }
        "vmess" | "vless" => {
            v["uuid"] = json!(user);
            q.put("packetEncoding", "packet_encoding", &mut v);
            if kind == "vless" {
                q.put("flow", "flow", &mut v);
            } else {
                v["security"] = json!(q.first(&["scy", "encryption"]).unwrap_or("auto"));
                q.number(
                    if q.get("aid").is_some() {
                        "aid"
                    } else {
                        "alterId"
                    },
                    "alter_id",
                    &mut v,
                )?;
                for (key, field) in [
                    ("globalPadding", "global_padding"),
                    ("authenticatedLength", "authenticated_length"),
                ] {
                    if q.get(key).is_some() {
                        v[field] = q.flag(key)?.into();
                    }
                }
            }
            transport(q, network, &mut v)?;
        }
        "trojan" => {
            v["password"] = json!(joined);
            transport(q, network, &mut v)?;
        }
        "anytls" => {
            v["password"] = json!(joined);
            for key in ["idle_session_check_interval", "idle_session_timeout"] {
                q.put(key, key, &mut v);
            }
            q.number("min_idle_session", "min_idle_session", &mut v)?;
        }
        "juicity" | "tuic" => {
            v["uuid"] = json!(user);
            v["password"] = json!(pass);
            if kind == "tuic" {
                for k in ["congestion_control", "udp_relay_mode", "heartbeat"] {
                    q.put(k, k, &mut v);
                }
                for k in ["udp_over_stream", "zero_rtt_handshake"] {
                    if q.flag(k)? {
                        v[k] = true.into();
                    }
                }
            }
        }
        "shadowtls" => {
            v["version"] = json!(
                q.get("version")
                    .unwrap_or("3")
                    .parse::<u8>()
                    .map_err(|_| BAD)?
            );
            v["password"] = json!(if pass.is_empty() { user } else { pass });
        }
        "ssh" => {
            if !user.is_empty() && q.get("user").is_some()
                || !pass.is_empty() && q.get("password").is_some()
            {
                return Err(BAD);
            }
            v["user"] = json!(q.get("user").unwrap_or(&user));
            let password = q.get("password").unwrap_or(&pass);
            if !password.is_empty() {
                v["password"] = json!(password);
            }
            if let Some(key) = q.get("private_key") {
                let decoded = String::from_utf8(decode64(key)?).map_err(|_| BAD)?;
                v["private_key"] = json!(decoded.lines().collect::<Vec<_>>());
            }
            for k in ["private_key_passphrase", "client_version"] {
                q.put(k, k, &mut v);
            }
            for k in ["host_key", "host_key_algorithms"] {
                if let Some(s) = q.get(k) {
                    v[k] = json!(s.split(',').collect::<Vec<_>>());
                }
            }
        }
        "hysteria" | "hysteria2" => {
            if kind == "hysteria2" {
                v["password"] = json!(joined);
                if let Some(password) = q.get("obfs-password") {
                    v["obfs"] =
                        json!({"type":q.get("obfs").unwrap_or("salamander"),"password":password});
                } else if !matches!(q.get("obfs"), None | Some("" | "none")) {
                    return Err(BAD);
                }
            } else {
                q.put("auth", "auth_str", &mut v);
                q.put("obfsParam", "obfs", &mut v);
                for key in ["recv_window_conn", "recv_window"] {
                    q.number(key, key, &mut v)?;
                }
                if q.flag("disable_mtu_discovery")? {
                    v["disable_mtu_discovery"] = true.into();
                }
            }
            if let Some(ranges) = q.get("mport") {
                v["server_ports"] = json!(
                    ranges
                        .split(',')
                        .map(|s| if s.contains('-') {
                            s.replace('-', ":")
                        } else {
                            format!("{s}:{s}")
                        })
                        .collect::<Vec<_>>()
                );
            }
            q.put("hop_interval", "hop_interval", &mut v);
            q.number("upmbps", "up_mbps", &mut v)?;
            q.number("downmbps", "down_mbps", &mut v)?;
        }
        _ => return Err(BAD),
    }
    dial(q, &mut v)?;
    if matches!(security, "tls" | "reality") {
        let mut tls = json!({"enabled":true});
        if let Some(sni) = q
            .first(&[
                "sni",
                "peer",
                "tls_server_name",
                "serverName",
                "server_name",
            ])
            .filter(|s| !s.is_empty())
        {
            tls["server_name"] = json!(sni);
        }
        if let Some(alpn) = q.get("alpn").filter(|s| !s.is_empty()) {
            tls["alpn"] = json!(alpn.split(',').collect::<Vec<_>>());
        }
        if let Some(fp) = q.get("fp").or((security == "reality").then_some("chrome")) {
            tls["utls"] = json!({"enabled":true,"fingerprint":fp});
        }
        if security == "reality" {
            tls["reality"] = json!({"enabled":true,"public_key":q.get("pbk").ok_or(BAD)?,"short_id":q.get("sid").unwrap_or("")});
            if let Some(spx) = q.get("spx") {
                text(spx, 256)?;
            }
        }
        for (k, key) in [
            ("tls_fragment", "fragment"),
            ("tls_record_fragment", "record_fragment"),
            ("disable_sni", "disable_sni"),
        ] {
            if q.get(k).is_some() {
                tls[key] = q.flag(k)?.into();
            }
        }
        if q.get("tls_tricks").is_some() {
            tls["tls_tricks"] = json!({"mixedcase_sni":q.flag("tls_tricks")?});
        }
        for key in ["min_version", "max_version", "fragment_fallback_delay"] {
            q.put(&format!("tls_{key}"), key, &mut tls);
        }
        for key in [
            "cipher_suites",
            "curve_preferences",
            "certificate_public_key_sha256",
        ] {
            if let Some(s) = q.get(&format!("tls_{key}")) {
                tls[key] = json!(s.split(',').collect::<Vec<_>>());
            }
        }
        if let Some(pin) = q.get("pinSHA256") {
            if tls.get("certificate_public_key_sha256").is_some() {
                return Err(BAD);
            }
            tls["certificate_public_key_sha256"] = json!([normalize_sha256_pin(pin)?]);
        }
        if q.flag("ech_enabled")? {
            let mut ech = json!({"enabled":true});
            q.put("ech_server_name", "query_server_name", &mut ech);
            if let Some(config) = q.get("ech_config") {
                ech["config"] = json!(config.split(',').collect::<Vec<_>>());
            }
            tls["ech"] = ech;
        }
        v["tls"] = tls;
    }
    profile(v, name)
}

fn dial(q: &Query, v: &mut Value) -> Result<()> {
    for k in [
        "tcp_fast_open",
        "tcp_multi_path",
        "udp_fragment",
        "reuse_addr",
    ] {
        if q.get(k).is_some() {
            v[k] = q.flag(k)?.into();
        }
    }
    for key in [
        "connect_timeout",
        "bind_interface",
        "inet4_bind_address",
        "inet6_bind_address",
    ] {
        q.put(key, key, v);
    }
    if q.flag("mux")? {
        let mut m = json!({"enabled":true});
        q.put("mux_protocol", "protocol", &mut m);
        for k in ["max_connections", "min_streams", "max_streams"] {
            q.number(&format!("mux_{k}"), k, &mut m)?;
        }
        if q.get("mux_padding").is_some() {
            m["padding"] = q.flag("mux_padding")?.into();
        }
        v["multiplex"] = m;
    }
    Ok(())
}

fn parse_headers(raw: &str, separator: char) -> Result<Value> {
    if raw.starts_with('{') {
        return strict_json(raw.as_bytes(), 8192);
    }
    let mut headers = serde_json::Map::new();
    let mut iter = raw.split(separator);
    while let Some(key) = iter.next() {
        let value = iter.next().ok_or(BAD)?;
        if headers.insert(key.to_owned(), json!(value)).is_some() || headers.len() > 32 {
            return Err(BAD);
        }
    }
    Ok(Value::Object(headers))
}

fn normalize_sha256_pin(raw: &str) -> Result<String> {
    let stripped = raw.strip_prefix("sha256/").unwrap_or(raw);
    if decode64(stripped).is_ok_and(|b| b.len() == 32) {
        return Ok(stripped.to_owned());
    }
    let hex: String = stripped.chars().filter(|&c| c != ':').collect();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BAD);
    }
    let mut bytes = [0u8; 32];
    for (slot, chunk) in bytes.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
        let pair = std::str::from_utf8(chunk).map_err(|_| BAD)?;
        *slot = u8::from_str_radix(pair, 16).map_err(|_| BAD)?;
    }
    Ok(standard64(&bytes))
}

fn transport(q: &Query, network: &str, v: &mut Value) -> Result<()> {
    let header_type = q.get("headerType");
    let network = match network {
        "tcp" if header_type == Some("http") => "http",
        "" | "tcp" | "raw" | "none" if matches!(header_type, None | Some("" | "none")) => {
            return Ok(());
        }
        "tcp" | "raw" | "none" | "" => return Err(BAD),
        "h2" if matches!(header_type, None | Some("" | "none")) => "http",
        other if matches!(header_type, None | Some("" | "none")) => other,
        _ => return Err(BAD),
    };
    let mut t = json!({"type":network});
    if network == "grpc" {
        q.put("serviceName", "service_name", &mut t);
        if !matches!(q.get("mode"), None | Some("" | "gun" | "multi")) {
            return Err(BAD);
        }
        if let Some(auth) = q.get("authority").filter(|s| !s.is_empty()) {
            host(auth)?;
        }
    } else {
        q.put("path", "path", &mut t);
        if let Some(h) = q.get("host").filter(|s| !s.is_empty()) {
            if network == "ws" {
                t["headers"] = json!({"Host":h});
            } else if network == "http" {
                t["host"] = json!(h.split(',').collect::<Vec<_>>());
            } else {
                t["host"] = json!(h);
            }
        }
        if let Some(headers) = q.get("headers") {
            let mut headers = parse_headers(headers, '|')?;
            if let Some(host) = t["headers"].get("Host") {
                if headers
                    .as_object()
                    .ok_or(BAD)?
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("host"))
                {
                    return Err(BAD);
                }
                headers["Host"] = host.clone();
            }
            t["headers"] = headers;
        }
        q.put("method", "method", &mut t);
    }
    if network == "ws" {
        q.number("max_early_data", "max_early_data", &mut t)?;
        q.put("early_data_header_name", "early_data_header_name", &mut t);
        if t.get("max_early_data").is_none()
            && let Some(raw_path) = t["path"].as_str().map(str::to_owned)
            && let Some((base, ed)) = raw_path.rsplit_once("?ed=")
        {
            let early = ed.parse::<u32>().map_err(|_| BAD)?;
            t["path"] = json!(base);
            t["max_early_data"] = json!(early);
            if t.get("early_data_header_name").is_none() {
                t["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
            }
        }
    }
    if matches!(network, "http" | "grpc") {
        for k in ["idle_timeout", "ping_timeout"] {
            q.put(k, k, &mut t);
        }
    }
    v["transport"] = t;
    Ok(())
}

fn xray(
    q: &Query,
    server: &str,
    port: u16,
    user: &str,
    network: &str,
    security: &str,
    name: Option<String>,
) -> Result<Profile> {
    let mut stream = json!({"network":network,"security":security});
    match network {
        "xhttp" | "splithttp" => {
            let mut t = json!({"mode":q.get("mode").unwrap_or("auto")});
            for k in ["host", "path"] {
                q.put(k, k, &mut t);
            }
            if let Some(extra) = q.get("extra") {
                t["extra"] = strict_json(extra.as_bytes(), 16384)?;
            }
            stream[format!("{network}Settings")] = t;
        }
        "ws" | "httpupgrade" => {
            let mut t = json!({});
            for k in ["host", "path"] {
                q.put(k, k, &mut t);
            }
            stream[format!("{network}Settings")] = t;
        }
        "grpc" => {
            stream["grpcSettings"] = json!({"serviceName":q.get("serviceName").unwrap_or("")})
        }
        "tcp" | "raw" if q.get("extra").is_none() => {}
        _ => return Err(BAD),
    }
    if matches!(security, "tls" | "reality") {
        let mut tls = json!({"serverName":q.first(&["sni", "peer","server_name","serverName"]).unwrap_or(server)});
        q.put("fp", "fingerprint", &mut tls);
        if security == "reality" {
            tls["publicKey"] = json!(q.get("pbk").ok_or(BAD)?);
            tls["shortId"] = json!(q.get("sid").unwrap_or(""));
            q.put("spx", "spiderX", &mut tls);
        } else if let Some(a) = q.get("alpn") {
            tls["alpn"] = json!(a.split(',').collect::<Vec<_>>());
        }
        stream[format!("{security}Settings")] = tls;
    }
    let mut settings = json!({"address":server,"port":port,"id":user,"encryption":q.get("encryption").unwrap_or("none")});
    q.put("flow", "flow", &mut settings);
    profile(
        json!({"protocol":"vless","settings":settings,"streamSettings":stream}),
        name,
    )
}

fn vmess(s: &str) -> Result<Profile> {
    let bytes = decode64(s)?;
    let doc = strict_json(&bytes, MAX_PROFILE)?;
    for (key, value) in doc.as_object().ok_or(BAD)? {
        match key.as_str() {
            "v" | "aid" | "port"
                if value.is_u64()
                    || value
                        .as_str()
                        .is_some_and(|s| s.is_empty() || s.parse::<u64>().is_ok()) => {}
            "ps" | "add" | "id" | "scy" | "net" | "type" | "host" | "path" | "tls" | "sni"
            | "alpn" | "fp"
                if value.is_string() => {}
            "allowInsecure" | "insecure"
                if value == false || value == "false" || value == "0" || value == 0 => {}
            _ => return Err(BAD),
        }
    }
    let strval = |key: &str| doc[key].as_str().unwrap_or("");
    let number = |key: &str| {
        doc[key]
            .as_u64()
            .or_else(|| strval(key).parse::<u64>().ok())
    };
    let mut v = json!({"type":"vmess","server":strval("add"),"server_port":number("port").ok_or(BAD)?,
        "uuid":strval("id"),"alter_id":number("aid").unwrap_or(0),"security":doc["scy"].as_str().filter(|s|!s.is_empty()).unwrap_or("auto")});
    if matches!(strval("tls"), "tls" | "1") {
        let mut tls = json!({"enabled":true});
        if !strval("sni").is_empty() {
            tls["server_name"] = json!(strval("sni"));
        }
        if !strval("alpn").is_empty() {
            tls["alpn"] = json!(strval("alpn").split(',').collect::<Vec<_>>());
        }
        if !strval("fp").is_empty() {
            tls["utls"] = json!({"enabled":true,"fingerprint":strval("fp")});
        }
        v["tls"] = tls;
    } else if !matches!(strval("tls"), "" | "none" | "0") {
        return Err(BAD);
    }
    let mut q = Query::default();
    for (k, d) in [
        ("host", "host"),
        ("path", "path"),
        ("serviceName", "path"),
        ("headerType", "type"),
    ] {
        if !strval(d).is_empty() {
            q.insert(k, strval(d))?;
        }
    }
    transport(&q, strval("net"), &mut v)?;
    profile(v, Some(strval("ps").into()))
}
