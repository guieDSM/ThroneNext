use crate::{BAD, parse_link};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use throne_model::{Error, MAX_PROFILE, Profile, Protocol, Result, encode64};

// Keep '+' distinct from a space and protect all URI delimiters, including
// credentials containing an '@', '#' or ':'.
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

fn escape(s: &str) -> String {
    utf8_percent_encode(s, COMPONENT).to_string()
}

fn field(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_string()
}

#[derive(Default)]
struct Params(String);

impl Params {
    fn pair(&mut self, key: &str, value: &str) {
        self.0.push(if self.0.is_empty() { '?' } else { '&' });
        self.0.push_str(key);
        self.0.push('=');
        self.0.push_str(&escape(value));
    }
    fn put(&mut self, key: &str, value: &Value) {
        if let Some(s) = value.as_str() {
            self.pair(key, s);
        } else if !value.is_null() {
            self.pair(key, &value.to_string());
        }
    }
    fn fields(&mut self, v: &Value, keys: &str) {
        for key in keys.split_ascii_whitespace() {
            self.put(key, &v[key]);
        }
    }
    fn list(&mut self, key: &str, v: &Value, separator: &str) {
        if let Some(values) = v.as_array() {
            let values: Vec<_> = values
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| item.to_string())
                })
                .collect();
            self.pair(key, &values.join(separator));
        }
    }
    fn dial(&mut self, v: &Value) {
        self.fields(
            v,
            "connect_timeout tcp_fast_open tcp_multi_path udp_fragment reuse_addr bind_interface inet4_bind_address inet6_bind_address",
        );
        let mux = &v["multiplex"];
        if mux["enabled"] == true {
            self.pair("mux", "true");
            for k in [
                "protocol",
                "min_streams",
                "max_streams",
                "max_connections",
                "padding",
            ] {
                self.put(&format!("mux_{k}"), &mux[k]);
            }
        }
    }
    fn tls(&mut self, p: Protocol, tls: &Value) {
        if tls["enabled"] != true {
            if p == Protocol::Trojan {
                self.pair("security", "none");
            }
            return;
        }
        if tls["reality"]["enabled"] == true {
            self.pair("security", "reality");
            self.put("pbk", &tls["reality"]["public_key"]);
            self.put("sid", &tls["reality"]["short_id"]);
        } else if matches!(p, Protocol::Vless | Protocol::Vmess | Protocol::Trojan) {
            self.pair("security", "tls");
        }
        self.put("sni", &tls["server_name"]);
        self.put("fp", &tls["utls"]["fingerprint"]);
        self.put("disable_sni", &tls["disable_sni"]);
        self.put("tls_tricks", &tls["tls_tricks"]["mixedcase_sni"]);
        self.list("alpn", &tls["alpn"], ",");
        for k in [
            "fragment",
            "record_fragment",
            "fragment_fallback_delay",
            "min_version",
            "max_version",
        ] {
            self.put(&format!("tls_{k}"), &tls[k]);
        }
        for k in [
            "cipher_suites",
            "curve_preferences",
            "certificate_public_key_sha256",
        ] {
            self.list(&format!("tls_{k}"), &tls[k], ",");
        }
        if tls["ech"]["enabled"] == true {
            self.pair("ech_enabled", "true");
            self.put("ech_server_name", &tls["ech"]["query_server_name"]);
            self.list("ech_config", &tls["ech"]["config"], ",");
        }
    }
    fn transport(&mut self, t: &Value) {
        if !t.is_object() {
            return;
        }
        self.fields(
            t,
            "type path method idle_timeout ping_timeout max_early_data early_data_header_name",
        );
        self.put("serviceName", &t["service_name"]);
        if let Some(host) = t["host"].as_str() {
            self.pair("host", host);
        } else {
            self.list("host", &t["host"], ",");
        }
        if let Some(mut headers) = t["headers"].as_object().cloned() {
            if t["type"] == "ws"
                && let Some(host) = headers.remove("Host")
            {
                self.put("host", &host);
            }
            if !headers.is_empty() {
                self.put("headers", &Value::Object(headers));
            }
        }
    }
    fn xray(&mut self, v: &Value) {
        let s = &v["streamSettings"];
        self.fields(&v["settings"], "encryption flow");
        self.put("type", &s["network"]);
        self.put("security", &s["security"]);
        let t = &s[format!("{}Settings", field(s, "network"))];
        self.fields(t, "mode path host serviceName extra");
        let tls = &s[format!("{}Settings", field(s, "security"))];
        self.put("sni", &tls["serverName"]);
        self.put("fp", &tls["fingerprint"]);
        self.put("pbk", &tls["publicKey"]);
        self.put("sid", &tls["shortId"]);
        self.put("spx", &tls["spiderX"]);
        self.list("alpn", &tls["alpn"], ",");
    }
}

fn credentials(user: &Value, password: &Value) -> String {
    let mut encoded = escape(user.as_str().unwrap_or_default());
    if let Some(p) = password.as_str() {
        encoded.push(':');
        encoded.push_str(&escape(p));
    }
    encoded
}

fn candidate(p: &Profile) -> Option<String> {
    use Protocol::*;
    let v = &p.settings;
    let mut scheme = p.kind.as_str();
    let mut q = Params::default();
    let mut server = v["server"].as_str().unwrap_or_default();
    let mut port = v["server_port"].as_u64();
    q.dial(v);
    q.tls(p.kind, &v["tls"]);
    q.transport(&v["transport"]);
    let mut auth = String::new();
    match p.kind {
        Socks | Http | Naive | Trusttunnel | Mieru => {
            auth = credentials(&v["username"], &v["password"]);
            scheme = match p.kind {
                Http if v["tls"]["enabled"] == true => "https",
                Socks => match v["version"].as_str()? {
                    "4" => "socks4",
                    "4a" => "socks4a",
                    _ => "socks5",
                },
                Trusttunnel => "tt",
                Naive if v["quic"] == true => "naive+quic",
                Naive => "naive+https",
                Mieru => {
                    if let Some(n) = port.take() {
                        q.pair("port", &n.to_string());
                        q.put("protocol", &v["transport"]);
                    }
                    if let Some(ranges) = v["server_ports"].as_array() {
                        for item in ranges {
                            q.put("port", item);
                            q.put("protocol", &v["transport"]);
                        }
                    }
                    q.fields(v, "multiplexing");
                    q.put("traffic-pattern", &v["traffic_pattern"]);
                    "mierus"
                }
                _ => scheme,
            };
            q.fields(v, "path headers health_check");
            q.put("uot", &v["udp_over_tcp"]);
            q.put("congestion_control", &v["quic_congestion_control"]);
        }
        Shadowsocks => {
            scheme = "ss";
            auth = encode64(format!("{}:{}", field(v, "method"), field(v, "password")).as_bytes());
            q.put("uot", &v["udp_over_tcp"]);
            if let Some(plugin) = v["plugin"].as_str() {
                let opts = field(v, "plugin_opts");
                q.pair("plugin", &format!("{plugin};{opts}"));
            }
        }
        Vmess | Vless => {
            auth = escape(v["uuid"].as_str()?);
            q.fields(v, "flow");
            q.put("packetEncoding", &v["packet_encoding"]);
            if p.kind == Vmess {
                q.put("encryption", &v["security"]);
                q.put("alterId", &v["alter_id"]);
                q.put("globalPadding", &v["global_padding"]);
                q.put("authenticatedLength", &v["authenticated_length"]);
            } else {
                q.pair("encryption", "none");
            }
        }
        Xray if v["protocol"] == "vless" => {
            scheme = "vless";
            auth = escape(v["settings"]["id"].as_str()?);
            server = v["settings"]["address"].as_str()?;
            port = v["settings"]["port"].as_u64();
            q.xray(v);
        }
        Anytls | Trojan => {
            auth = escape(v["password"].as_str()?);
            q.fields(
                v,
                "idle_session_check_interval idle_session_timeout min_idle_session",
            );
        }
        Shadowtls => {
            auth = credentials(&Value::Null, &v["password"]);
            q.fields(v, "version");
        }
        Hysteria | Hysteria2 => {
            q.put("upmbps", &v["up_mbps"]);
            q.put("downmbps", &v["down_mbps"]);
            q.fields(v, "hop_interval");
            if let Some(ranges) = v["server_ports"].as_array() {
                let ports: Vec<_> = ranges
                    .iter()
                    .map(|s| s.as_str().unwrap_or_default().replace(':', "-"))
                    .collect();
                q.pair("mport", &ports.join(","));
            }
            if p.kind == Hysteria2 {
                auth = escape(v["password"].as_str()?);
                q.put("obfs", &v["obfs"]["type"]);
                q.put("obfs-password", &v["obfs"]["password"]);
            } else {
                q.fields(v, "recv_window_conn recv_window disable_mtu_discovery");
                q.put("obfsParam", &v["obfs"]);
                q.put("auth", &v["auth_str"]);
            }
        }
        Tuic | Juicity => {
            auth = credentials(&v["uuid"], &v["password"]);
            q.fields(
                v,
                "congestion_control udp_relay_mode udp_over_stream zero_rtt_handshake heartbeat",
            );
        }
        Ssh => {
            auth = credentials(&v["user"], &v["password"]);
            q.fields(v, "client_version private_key_passphrase");
            for k in ["host_key", "host_key_algorithms"] {
                q.list(k, &v[k], ",");
            }
            if let Some(lines) = v["private_key"].as_array() {
                let lines: Vec<_> = lines.iter().filter_map(Value::as_str).collect();
                q.pair("private_key", &encode64(lines.join("\n").as_bytes()));
            }
        }
        Wireguard => {
            scheme = "wg";
            let peer = &v["peers"][0];
            server = peer["address"].as_str()?;
            port = peer["port"].as_u64();
            q.fields(v, "private_key mtu udp_timeout");
            q.put("workers", &v["workers"]);
            q.list("local_address", &v["address"], ",");
            q.fields(
                peer,
                "public_key pre_shared_key persistent_keepalive_interval",
            );
            q.list("reserved", &peer["reserved"], "-");
            if let Some(awg) = v["amnezia_wg"].as_object() {
                q.pair("enable_amnezia", "true");
                for (k, val) in awg {
                    q.put(k, val);
                }
            }
        }
        Tailscale => {
            scheme = "ts";
            server = "tailscale";
            q.fields(
                v,
                "auth_key hostname exit_node accept_routes exit_node_allow_lan_access ephemeral",
            );
        }
        _ => return None,
    };
    if !auth.is_empty() {
        auth.push('@');
    }
    let host = if server.contains(':') {
        format!("[{server}]")
    } else {
        server.to_owned()
    };
    let port = port.map_or_else(String::new, |n| format!(":{n}"));
    Some(format!(
        "{scheme}://{auth}{host}{port}{}#{}",
        q.0,
        escape(&p.name)
    ))
}

/// Only use a native URI if it carries the entire normalized profile. This
/// includes defaults and parameters added by future versions of the importer.
pub(super) fn link(p: &Profile) -> Result<String> {
    if let Some(uri) = candidate(p)
        && parse_link(&uri).as_ref() == Ok(p)
    {
        return Ok(uri);
    }
    let mut node = p.settings.clone();
    if !node.is_object() {
        return Err(BAD);
    }
    match p.kind {
        Protocol::SingConfig | Protocol::XrayConfig => {
            node = json!({"type":"custom","name":p.name,
            "subtype":if p.kind==Protocol::SingConfig {"fullconfig"}else{"xrayfullconfig"},"config":node.to_string()})
        }
        Protocol::Autoselector | Protocol::Chain => {
            node["type"] = json!(p.kind);
            node["name"] = json!(p.name);
        }
        _ => node["tag"] = json!(p.name),
    }
    for payload in [node, serde_json::to_value(p).map_err(|_| BAD)?] {
        let data = serde_json::to_vec(&payload).map_err(|_| BAD)?;
        if data.len() <= MAX_PROFILE {
            let uri = format!("throne://add/{}", encode64(&data));
            if parse_link(&uri).as_ref() == Ok(p) {
                return Ok(uri);
            }
        }
    }
    Err(Error::LimitExceeded)
}
