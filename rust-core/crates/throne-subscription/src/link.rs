use crate::{BAD, profile, wireguard};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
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
pub(super) struct Query(BTreeMap<String, Vec<String>>);
impl Query {
    fn parse(raw: &str, repeat: bool) -> Result<Self> {
        let mut result = Self::default();
        for pair in raw.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let k = decode(k)?;
            if k.len() > 64 || k.is_empty() || result.0.len() > 128 {
                return Err(BAD);
            }
            let multi = repeat && matches!(k.as_str(), "port" | "protocol");
            let values = result.0.entry(k).or_default();
            if (!values.is_empty() && !multi) || values.len() >= 128 {
                return Err(BAD);
            }
            values.push(decode(v)?);
        }
        Ok(result)
    }
    pub(super) fn get(&self, k: &str) -> Option<&str> {
        self.0.get(k)?.first().map(String::as_str)
    }
    fn first(&self, keys: &[&str]) -> Option<&str> {
        keys.iter().find_map(|k| self.get(k))
    }
    fn flag(&self, k: &str) -> Result<bool> {
        match self.get(k) {
            None | Some("0" | "false" | "") => Ok(false),
            Some("1" | "true") => Ok(true),
            _ => Err(BAD),
        }
    }
    fn put(&self, k: &str, name: &str, v: &mut Value) {
        if let Some(s) = self.get(k).filter(|s| !s.is_empty()) {
            v[name] = json!(s);
        }
    }
    fn number(&self, k: &str, name: &str, v: &mut Value) -> Result<()> {
        if let Some(s) = self.get(k) {
            v[name] = json!(s.parse::<u32>().map_err(|_| BAD)?);
        }
        Ok(())
    }
}

fn url_base(s: &str) -> Result<Url> {
    if s.contains('\\') || s.chars().any(char::is_whitespace) {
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
    let url = url_base(raw)?;
    if !matches!(url.path(), "" | "/") {
        return Err(BAD);
    }
    let q = Query::parse(url.query().unwrap_or(""), scheme == "mierus")?;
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
    for key in q.0.keys() {
        if key.ends_with("_path")
            || matches!(
                key.as_str(),
                "command"
                    | "exec"
                    | "detour"
                    | "extra_core_args"
                    | "plugin_path"
                    | "bind_interface"
                    | "listen"
                    | "listen_port"
            )
        {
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
    let port = url
        .port_or_known_default()
        .or(match scheme {
            "ssh" => Some(22),
            "hy2" | "hysteria2" | "tt" | "juicity" | "tuic" | "shadowtls" | "anytls"
            | "naive+https" | "naive+quic" => Some(443),
            "mierus" => Some(1),
            _ => None,
        })
        .filter(|p| *p != 0)
        .ok_or(BAD)?;
    if scheme == "wg" || scheme == "wireguard" {
        return wireguard::link(&q, &server, port, &user, name);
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
    let network = q.get("type").unwrap_or("tcp");
    let security = q
        .get("security")
        .unwrap_or(if matches!(scheme, "https" | "trojan") {
            "tls"
        } else {
            "none"
        });
    if kind == "vless"
        && (matches!(network, "xhttp" | "splithttp")
            || q.get("extra").is_some()
            || !matches!(q.get("encryption"), None | Some("" | "none")))
    {
        return xray(&q, &server, port, &user, network, security, name);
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
            }
            if kind == "mieru" {
                let mut ranges = Vec::new();
                v.as_object_mut().unwrap().remove("server_port");
                for s in q.0.get("port").ok_or(BAD)? {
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
                if q.0
                    .get("protocol")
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
            if kind == "vless" {
                q.put("flow", "flow", &mut v);
                q.put("packetEncoding", "packet_encoding", &mut v);
            } else {
                v["security"] = json!(q.get("scy").unwrap_or("auto"));
                q.number("aid", "alter_id", &mut v)?;
            }
            transport(&q, network, &mut v)?;
        }
        "trojan" => {
            v["password"] = json!(joined);
            transport(&q, network, &mut v)?;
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
                if let Some(obfs) = q.get("obfs") {
                    v["obfs"] = json!({"type":obfs,"password":q.get("obfs-password").ok_or(BAD)?});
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
    if !matches!(security, "" | "none" | "tls" | "reality") {
        return Err(BAD);
    }
    if matches!(security, "tls" | "reality")
        || matches!(
            kind,
            "juicity"
                | "tuic"
                | "naive"
                | "trusttunnel"
                | "hysteria"
                | "hysteria2"
                | "anytls"
                | "shadowtls"
        )
    {
        let mut tls = json!({"enabled":true});
        if let Some(sni) = q
            .first(&["sni", "peer", "tls_server_name", "serverName"])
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
        }
        for (k, key) in [
            ("tls_fragment", "fragment"),
            ("tls_record_fragment", "record_fragment"),
            ("disable_sni", "disable_sni"),
        ] {
            if q.flag(k)? {
                tls[key] = true.into();
            }
        }
        v["tls"] = tls;
    }
    profile(v, name)
}

fn transport(q: &Query, network: &str, v: &mut Value) -> Result<()> {
    let network = match network {
        "tcp" if q.get("headerType") == Some("http") => "http",
        "" | "tcp" | "raw" | "none" => return Ok(()),
        "h2" => "http",
        other => other,
    };
    let mut t = json!({"type":network});
    if network == "grpc" {
        q.put("serviceName", "service_name", &mut t);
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
            t["headers"] = strict_json(headers.as_bytes(), 8192)?;
        }
        q.put("method", "method", &mut t);
    }
    if network == "ws" {
        q.number("max_early_data", "max_early_data", &mut t)?;
        q.put("early_data_header_name", "early_data_header_name", &mut t);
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
        let mut tls = json!({"serverName":q.get("sni").unwrap_or(server)});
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
            q.0.insert(k.into(), vec![strval(d).into()]);
        }
    }
    transport(&q, strval("net"), &mut v)?;
    profile(v, Some(strval("ps").into()))
}
