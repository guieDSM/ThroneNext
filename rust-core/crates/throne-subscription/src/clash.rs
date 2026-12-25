use crate::{BAD, profile, push};
use saphyr_parser::{Event, Parser};
use serde_json::{Map, Value, json};
use throne_model::*;

enum Node {
    Map(Map<String, Value>, Option<String>),
    Array(Vec<Value>),
}

/// Consume parser events without resolving tags, aliases, anchors, merges or
/// implicit scalar types. Credentials such as "001234" must stay strings.
fn yaml(input: &str) -> Result<Value> {
    let mut stack = Vec::new();
    let mut root = None;
    let mut documents = 0;
    for (count, event) in Parser::new_from_str(input).enumerate() {
        if count >= MAX_NODES {
            return Err(Error::LimitExceeded);
        }
        let (event, _) = event.map_err(|_| BAD)?;
        let item = match event {
            Event::StreamStart | Event::StreamEnd | Event::DocumentEnd => continue,
            Event::DocumentStart(_) if documents == 0 => {
                documents += 1;
                continue;
            }
            Event::MappingStart(0, None) if stack.len() < MAX_DEPTH => {
                stack.push(Node::Map(Map::new(), None));
                continue;
            }
            Event::SequenceStart(0, None) if stack.len() < MAX_DEPTH => {
                stack.push(Node::Array(Vec::new()));
                continue;
            }
            Event::SequenceEnd => match stack.pop() {
                Some(Node::Array(a)) => Value::Array(a),
                _ => return Err(BAD),
            },
            Event::MappingEnd => match stack.pop() {
                Some(Node::Map(m, None)) => Value::Object(m),
                _ => return Err(BAD),
            },
            Event::Scalar(s, _, 0, None) if s.len() <= 65536 => Value::String(s.into_owned()),
            _ => return Err(BAD),
        };
        match stack.last_mut() {
            Some(Node::Array(a)) => a.push(item),
            Some(Node::Map(m, pending)) => {
                if let Some(k) = pending.take() {
                    if m.insert(k, item).is_some() {
                        return Err(BAD);
                    }
                } else {
                    let Value::String(key) = item else {
                        return Err(BAD);
                    };
                    if key == "<<" || key.len() > 256 {
                        return Err(BAD);
                    }
                    *pending = Some(key);
                }
            }
            None if root.is_none() => root = Some(item),
            None => return Err(BAD),
        }
    }
    if !stack.is_empty() || documents != 1 {
        return Err(BAD);
    }
    root.ok_or(BAD)
}

pub(super) fn parse(raw: &str, result: &mut Vec<Profile>) -> Result<()> {
    let mut doc = yaml(raw)?;
    let Some(Value::Array(proxies)) = doc.as_object_mut().and_then(|m| m.remove("proxies")) else {
        return Err(BAD);
    };
    for item in proxies {
        push(result, convert(item)?)?;
    }
    Ok(())
}

fn shape(src: &Value) -> Result<()> {
    for (field, value) in src.as_object().ok_or(BAD)? {
        let nested = match field.as_str() {
            "plugin-opts" => "mode host path tls mux",
            "reality-opts" => "public-key short-id",
            "ws-opts" => "path headers max-early-data early-data-header-name v2ray-http-upgrade",
            "grpc-opts" => "grpc-service-name",
            "h2-opts" | "http-opts" => "path host method headers",
            "xhttp-opts" => "path host mode extra",
            "smux" => "enabled protocol max-connections min-streams max-streams padding",
            "reserved" | "alpn" | "allowed-ips" | "host-key" | "host-key-algorithms"
                if value
                    .as_array()
                    .is_some_and(|v| v.iter().all(Value::is_string)) =>
            {
                continue;
            }
            "name"
            | "type"
            | "server"
            | "port"
            | "username"
            | "password"
            | "uuid"
            | "cipher"
            | "flow"
            | "network"
            | "tls"
            | "sni"
            | "servername"
            | "client-fingerprint"
            | "alterId"
            | "packet-encoding"
            | "congestion-controller"
            | "udp-relay-mode"
            | "auth-str"
            | "plugin"
            | "up"
            | "down"
            | "obfs"
            | "obfs-password"
            | "ip"
            | "ipv6"
            | "private-key"
            | "public-key"
            | "pre-shared-key"
            | "skip-cert-verify"
            | "allow-insecure"
            | "udp"
            | "tfo"
            | "mptcp"
            | "encryption"
            | "mtu"
            | "persistent-keepalive"
            | "ports"
            | "hop-interval"
            | "heartbeat-interval"
            | "reduce-rtt"
            | "udp-over-tcp"
            | "ip-version"
            | "client-version"
                if value.is_string() =>
            {
                continue;
            }
            _ => return Err(BAD),
        };
        for (k, v) in value.as_object().ok_or(BAD)? {
            if !nested.split_ascii_whitespace().any(|key| key == k)
                || !(v.is_string()
                    || matches!(k.as_str(), "headers" | "extra") && v.is_object()
                    || matches!(k.as_str(), "host" | "path")
                        && v.as_array().is_some_and(|a| a.iter().all(Value::is_string)))
            {
                return Err(BAD);
            }
        }
    }
    Ok(())
}

fn convert(src: Value) -> Result<Profile> {
    shape(&src)?;
    let get = |key: &str| src[key].as_str().filter(|s| !s.is_empty());
    let flag = |key: &str| -> Result<bool> {
        match get(key) {
            Some("true" | "1") => Ok(true),
            None | Some("false" | "0") => Ok(false),
            _ => Err(BAD),
        }
    };
    if flag("skip-cert-verify")?
        || flag("allow-insecure")?
        || get("servername").is_some() && get("sni").is_some() && get("servername") != get("sni")
        || get("ip-version").is_some_and(|s| !matches!(s, "dual" | "ipv4-prefer"))
    {
        return Err(BAD);
    }
    let kind = match get("type").ok_or(BAD)? {
        "ss" => "shadowsocks",
        "socks5" => "socks",
        "hy2" => "hysteria2",
        "vmess" | "vless" | "trojan" | "http" | "tuic" | "hysteria" | "hysteria2" | "anytls"
        | "ssh" | "wireguard" => get("type").ok_or(BAD)?,
        _ => return Err(Error::Unsupported),
    };
    let server = get("server").ok_or(BAD)?;
    let port = get("port").ok_or(BAD)?.parse::<u16>().map_err(|_| BAD)?;
    let name = get("name").map(str::to_owned);
    let mut v = json!({"type":kind,"server":server,"server_port":port});
    if kind == "wireguard" {
        let mut addresses = Vec::new();
        for (key, bits) in [("ip", 32), ("ipv6", 128)] {
            if let Some(addr) = get(key) {
                addresses.push(if addr.contains('/') {
                    addr.to_string()
                } else {
                    format!("{addr}/{bits}")
                });
            }
        }
        let mut peer =
            json!({"address":server,"port":port,"public_key":get("public-key").ok_or(BAD)?});
        if let Some(key) = get("pre-shared-key") {
            peer["pre_shared_key"] = json!(key);
        }
        if let Some(items) = src["reserved"].as_array() {
            peer["reserved"] = json!(
                items
                    .iter()
                    .map(|x| x.as_str().ok_or(BAD)?.parse::<u8>().map_err(|_| BAD))
                    .collect::<Result<Vec<_>>>()?
            );
        }
        if let Some(ips) = src.get("allowed-ips") {
            peer["allowed_ips"] = ips.clone();
        }
        if let Some(interval) = get("persistent-keepalive") {
            peer["persistent_keepalive_interval"] =
                json!(interval.parse::<u16>().map_err(|_| BAD)?);
        }
        let mut v = json!({"type":"wireguard","private_key":get("private-key").ok_or(BAD)?,"address":addresses,"peers":[peer]});
        if let Some(mtu) = get("mtu") {
            v["mtu"] = json!(mtu.parse::<u16>().map_err(|_| BAD)?);
        }
        return profile(v, name);
    }
    if kind == "socks" {
        v["version"] = json!("5");
    }
    if kind == "ssh" {
        if let Some(key) = get("private-key") {
            if !key.starts_with("-----BEGIN ") {
                return Err(BAD);
            }
            v["private_key"] = json!(key.lines().collect::<Vec<_>>());
        }
        for (k, name) in [
            ("host-key", "host_key"),
            ("host-key-algorithms", "host_key_algorithms"),
            ("client-version", "client_version"),
        ] {
            if let Some(x) = src.get(k) {
                v[name] = x.clone();
            }
        }
    }
    if get("udp").is_some() && !flag("udp")? {
        v["network"] = json!("tcp");
    }
    for (k, name) in [
        ("tfo", "tcp_fast_open"),
        ("mptcp", "tcp_multi_path"),
        ("reduce-rtt", "zero_rtt_handshake"),
        ("udp-over-tcp", "udp_over_tcp"),
    ] {
        if get(k).is_some() {
            v[name] = flag(k)?.into();
        }
    }
    for (k, name) in [
        ("hop-interval", "hop_interval"),
        ("heartbeat-interval", "heartbeat"),
    ] {
        if let Some(s) = get(k) {
            v[name] = json!(if s.bytes().all(|c| c.is_ascii_digit()) {
                format!("{s}s")
            } else {
                s.to_owned()
            });
        }
    }
    if let Some(ranges) = get("ports") {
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
    for (key, out) in [
        ("username", if kind == "ssh" { "user" } else { "username" }),
        ("password", "password"),
        ("uuid", "uuid"),
        (
            "cipher",
            if kind == "vmess" {
                "security"
            } else {
                "method"
            },
        ),
        ("flow", "flow"),
        ("packet-encoding", "packet_encoding"),
        ("congestion-controller", "congestion_control"),
        ("udp-relay-mode", "udp_relay_mode"),
        ("auth-str", "auth_str"),
    ] {
        if let Some(s) = get(key) {
            v[out] = json!(s);
        }
    }
    if let Some(plugin) = get("plugin") {
        let opts = &src["plugin-opts"];
        let mode = opts["mode"].as_str().ok_or(BAD)?;
        let host = opts["host"].as_str().unwrap_or("");
        if mode.contains(';') || host.contains(';') {
            return Err(BAD);
        }
        match plugin {
            "obfs" => {
                v["plugin"] = json!("obfs-local");
                v["plugin_opts"] = json!(format!("obfs={mode};obfs-host={host}"));
            }
            "v2ray-plugin" => {
                v["plugin"] = json!(plugin);
                let mut out = format!("mode={mode};host={host}");
                if let Some(path) = opts.get("path") {
                    let path = path.as_str().filter(|s| !s.contains(';')).ok_or(BAD)?;
                    out.push_str(&format!(";path={path}"));
                }
                for key in ["tls", "mux"] {
                    match opts[key].as_str() {
                        Some("true") => out.push_str(&format!(";{key}")),
                        Some("false") | None => {}
                        _ => return Err(BAD),
                    }
                }
                v["plugin_opts"] = json!(out);
            }
            _ => return Err(BAD),
        }
    }
    if let Some(id) = get("alterId") {
        v["alter_id"] = json!(id.parse::<u16>().map_err(|_| BAD)?);
    }
    if kind == "hysteria2"
        && let Some(obfs) = get("obfs")
    {
        v["obfs"] = json!({"type":obfs,"password":get("obfs-password").ok_or(BAD)?});
    }
    for k in ["up", "down"] {
        if let Some(raw) = get(k) {
            v[format!("{k}_mbps")] = json!(parse_mbps(raw)?);
        }
    }
    if let Some(smux) = src["smux"].as_object() {
        let mut m = json!({});
        if let Some(enabled) = smux.get("enabled").and_then(Value::as_str) {
            m["enabled"] = match enabled {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => return Err(BAD),
            }
            .into();
        }
        if let Some(proto) = smux.get("protocol").and_then(Value::as_str) {
            m["protocol"] = json!(proto);
        }
        for (src_k, dst_k) in [
            ("max-connections", "max_connections"),
            ("min-streams", "min_streams"),
            ("max-streams", "max_streams"),
        ] {
            if let Some(val) = smux.get(src_k).and_then(Value::as_str) {
                m[dst_k] = json!(val.parse::<u32>().map_err(|_| BAD)?);
            }
        }
        if let Some(pad) = smux.get("padding").and_then(Value::as_str) {
            m["padding"] = match pad {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => return Err(BAD),
            }
            .into();
        }
        if !m.as_object().is_none_or(Map::is_empty) {
            v["multiplex"] = m;
        }
    }
    let network = get("network").unwrap_or("tcp");
    if network != "xhttp" && get("encryption").is_some_and(|s| s != "none") {
        return Err(Error::Unsupported);
    }
    let sni = get("servername").or_else(|| get("sni")).unwrap_or(server);
    let reality = &src["reality-opts"];
    if network == "xhttp" && kind == "vless" {
        let opts = &src["xhttp-opts"];
        let mut settings = json!({"address":server,"port":port,"id":get("uuid").ok_or(BAD)?,"encryption":get("encryption").unwrap_or("none")});
        if let Some(flow) = get("flow") {
            settings["flow"] = json!(flow);
        }
        let mut t = json!({"path":opts["path"].as_str().unwrap_or("/"),"host":opts["host"].as_str().unwrap_or(server),"mode":opts["mode"].as_str().unwrap_or("auto")});
        if let Some(extra) = opts.get("extra") {
            t["extra"] = extra.clone();
        }
        let mut stream = json!({"network":"xhttp","xhttpSettings":t});
        if reality.is_object() {
            stream["security"] = json!("reality");
            stream["realitySettings"] = json!({"serverName":sni,"fingerprint":get("client-fingerprint").unwrap_or("chrome"),
                "publicKey":reality["public-key"],"shortId":reality["short-id"].as_str().unwrap_or("")});
        } else if flag("tls")? {
            stream["security"] = json!("tls");
            stream["tlsSettings"] = json!({"serverName":sni});
        }
        return profile(
            json!({"protocol":"vless","settings":settings,"streamSettings":stream}),
            name,
        );
    }
    if matches!(kind, "vless" | "vmess" | "trojan") {
        match network {
            "ws" | "httpupgrade" => {
                let opts = &src["ws-opts"];
                let network = match opts["v2ray-http-upgrade"].as_str() {
                    Some("true") => "httpupgrade",
                    Some("false") | None => network,
                    _ => return Err(BAD),
                };
                let mut t = json!({"type":network,"path":opts["path"].as_str().unwrap_or("/")});
                if let Some(n) = opts.get("max-early-data") {
                    t["max_early_data"] =
                        json!(n.as_str().ok_or(BAD)?.parse::<u32>().map_err(|_| BAD)?);
                }
                if let Some(s) = opts.get("early-data-header-name") {
                    t["early_data_header_name"] = s.clone();
                }
                if let Some(h) = opts.get("headers") {
                    t["headers"] = h.clone();
                }
                v["transport"] = t;
            }
            "grpc" => {
                v["transport"] = json!({"type":"grpc","service_name":src["grpc-opts"]["grpc-service-name"].as_str().unwrap_or("")})
            }
            "h2" | "http" => {
                let opts = if network == "h2" {
                    &src["h2-opts"]
                } else {
                    &src["http-opts"]
                };
                let mut t = json!({"type":"http"});
                for k in ["method", "headers"] {
                    if let Some(x) = opts.get(k) {
                        t[k] = x.clone();
                    }
                }
                if let Some(h) = opts.get("host") {
                    t["host"] = h.clone();
                }
                if let Some(path) = opts.get("path") {
                    t["path"] = path
                        .as_array()
                        .and_then(|a| a.first())
                        .unwrap_or(path)
                        .clone();
                }
                v["transport"] = t;
            }
            "tcp" | "raw" => {}
            _ => return Err(BAD),
        }
    }
    if flag("tls")?
        || reality.is_object()
        || matches!(
            kind,
            "trojan" | "tuic" | "anytls" | "hysteria" | "hysteria2"
        )
    {
        let mut tls = json!({"enabled":true,"server_name":sni});
        if let Some(a) = src.get("alpn") {
            tls["alpn"] = a.clone();
        }
        if let Some(fp) = get("client-fingerprint").or(reality.is_object().then_some("chrome")) {
            tls["utls"] = json!({"enabled":true,"fingerprint":fp});
        }
        if reality.is_object() {
            tls["reality"] = json!({"enabled":true,"public_key":reality["public-key"],"short_id":reality["short-id"].as_str().unwrap_or("")});
        }
        v["tls"] = tls;
    }
    profile(v, name)
}

fn parse_mbps(raw: &str) -> Result<u32> {
    let trimmed = raw.trim();
    let split = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    if split == 0 {
        return Err(BAD);
    }
    let number = trimmed[..split].parse::<u64>().map_err(|_| BAD)?;
    let unit = trimmed[split..].trim();
    let mbps = match unit {
        "" | "mbps" | "Mbps" | "MBPS" | "M" | "m" => number,
        "MBps" | "MB/s" => number.checked_mul(8).ok_or(BAD)?,
        "gbps" | "Gbps" | "GBPS" | "G" | "g" => number.checked_mul(1000).ok_or(BAD)?,
        "GBps" | "GB/s" => number.checked_mul(8000).ok_or(BAD)?,
        "kbps" | "Kbps" | "KBPS" | "K" | "k" => number / 1000,
        "KBps" | "KB/s" => number.checked_mul(8).ok_or(BAD)? / 1000,
        _ => return Err(BAD),
    };
    u32::try_from(mbps).map_err(|_| BAD)
}
