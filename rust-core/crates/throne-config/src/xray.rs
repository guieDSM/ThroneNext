use super::*;
use serde_json::json;
use throne_model::host;
use uuid::Uuid;

pub(super) fn validate(v: &Value) -> Result<()> {
    object(v, "protocol settings streamSettings mux")?;
    let protocol = string(v, "protocol")?;
    let settings = &v["settings"];
    match protocol {
        "blackhole" | "freedom" => {
            if v.get("settings").is_some() {
                object(settings, "")?;
            }
            if v.get("streamSettings").is_some() || v.get("mux").is_some() {
                return Err(BAD);
            }
            return Ok(());
        }
        "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "http" => {}
        _ => return Err(BAD),
    }
    let single = |key: &str| -> Result<&Value> {
        object(settings, key)?;
        let a = settings[key]
            .as_array()
            .filter(|a| a.len() == 1)
            .ok_or(BAD)?;
        Ok(&a[0])
    };
    let peer = if settings.get("vnext").is_some() {
        single("vnext")?
    } else if settings.get("servers").is_some() {
        single("servers")?
    } else {
        settings
    };
    object(
        peer,
        "address port users id password user pass email security flow encryption level alterId method",
    )?;
    host(string(peer, "address")?)?;
    port(peer, "port")?;
    let user = if let Some(users) = peer.get("users") {
        let a = users.as_array().filter(|a| a.len() == 1).ok_or(BAD)?;
        object(
            &a[0],
            "id password user pass email security flow encryption level alterId",
        )?;
        &a[0]
    } else {
        peer
    };
    match protocol {
        "vless" | "vmess" => {
            Uuid::parse_str(string(user, "id")?).map_err(|_| BAD)?;
        }
        "shadowsocks" => {
            string(user, "method")?;
            string(user, "password")?;
        }
        "trojan" => {
            string(user, "password")?;
        }
        _ => {}
    }
    optional_fields(
        user,
        "user pass email password id flow encryption security method",
        Value::is_string,
    )?;
    optional_fields(user, "level alterId", |x| {
        x.as_u64().is_some_and(|n| n <= 65535)
    })?;
    if let Some(m) = v.get("mux") {
        object(m, "enabled concurrency xudpConcurrency xudpProxyUDP443")?;
        optional_fields(m, "enabled", Value::is_boolean)?;
        optional_fields(m, "concurrency xudpConcurrency", |x| {
            x.as_i64().is_some_and(|n| (-1..=256).contains(&n))
        })?;
    }
    if let Some(s) = v.get("streamSettings") {
        stream(s)?;
    }
    Ok(())
}

fn stream(s: &Value) -> Result<()> {
    object(
        s,
        "network security tlsSettings realitySettings wsSettings httpupgradeSettings grpcSettings xhttpSettings splithttpSettings",
    )?;
    optional_fields(s, "network", |v| {
        matches!(
            v.as_str(),
            Some("raw" | "tcp" | "ws" | "httpupgrade" | "grpc" | "xhttp" | "splithttp")
        )
    })?;
    optional_fields(s, "security", |v| {
        matches!(v.as_str(), Some("none" | "tls" | "reality"))
    })?;
    if s.get("tlsSettings").is_some() && s["security"] != "tls"
        || s.get("realitySettings").is_some() && s["security"] != "reality"
    {
        return Err(BAD);
    }
    if let Some(t) = s.get("tlsSettings") {
        object(
            t,
            "serverName allowInsecure alpn fingerprint minVersion maxVersion rejectUnknownSni pinnedPeerCertificateChainSha256",
        )?;
        if t.get("allowInsecure").is_some_and(|x| x != false) {
            return Err(BAD);
        }
        optional_fields(
            t,
            "serverName fingerprint minVersion maxVersion",
            Value::is_string,
        )?;
        optional_fields(t, "alpn pinnedPeerCertificateChainSha256", strings)?;
        if let Some(name) = t.get("serverName") {
            host(name.as_str().ok_or(BAD)?)?;
        }
    }
    if s["security"] == "reality" {
        let r = &s["realitySettings"];
        object(
            r,
            "serverName fingerprint publicKey password shortId spiderX show",
        )?;
        host(string(r, "serverName")?)?;
        let pk = string(r, "publicKey").or_else(|_| string(r, "password"))?;
        let sid = r["shortId"].as_str().unwrap_or("");
        if !key32(pk)
            || sid.len() > 16
            || !sid.len().is_multiple_of(2)
            || !sid.bytes().all(|c| c.is_ascii_hexdigit())
            || r["show"] == true
        {
            return Err(BAD);
        }
    }
    for key in [
        "wsSettings",
        "httpupgradeSettings",
        "grpcSettings",
        "xhttpSettings",
        "splithttpSettings",
    ] {
        let Some(t) = s.get(key) else {
            continue;
        };
        if s["network"] != key.trim_end_matches("Settings") {
            return Err(BAD);
        }
        match key {
            "grpcSettings" => {
                object(
                    t,
                    "authority serviceName multiMode idle_timeout health_check_timeout permit_without_stream initial_windows_size",
                )?;
            }
            "wsSettings" | "httpupgradeSettings" => {
                object(t, "path host headers heartbeatPeriod")?;
            }
            _ => {
                object(t, "path host headers mode extra")?;
                optional_fields(t, "mode", |x| {
                    matches!(
                        x.as_str(),
                        Some("auto" | "packet-up" | "stream-up" | "stream-one")
                    )
                })?;
                if let Some(extra) = t.get("extra") {
                    object(
                        extra,
                        "headers xPaddingBytes noGRPCHeader noSSEHeader scMaxEachPostBytes scMinPostsIntervalMs scStreamUpServerSecs xmux",
                    )?;
                    if let Some(h) = extra.get("headers") {
                        headers(h)?;
                    }
                    if let Some(x) = extra.get("xmux") {
                        let fields = object(
                            x,
                            "maxConcurrency maxConnections cMaxReuseTimes hMaxRequestTimes hMaxReusableSecs hKeepAlivePeriod",
                        )?;
                        for v in fields.values() {
                            range(v)?;
                        }
                    }
                    for k in [
                        "xPaddingBytes",
                        "scMaxEachPostBytes",
                        "scMinPostsIntervalMs",
                        "scStreamUpServerSecs",
                    ] {
                        if let Some(x) = extra.get(k) {
                            range(x)?;
                        }
                    }
                    optional_fields(extra, "noGRPCHeader noSSEHeader", Value::is_boolean)?;
                }
            }
        }
        optional_fields(t, "path host authority serviceName", Value::is_string)?;
        if let Some(h) = t.get("headers") {
            headers(h)?;
        }
    }
    Ok(())
}

fn range(v: &Value) -> Result<()> {
    let raw = if let Some(raw) = v.as_str() {
        raw.to_string()
    } else {
        v.as_u64().ok_or(BAD)?.to_string()
    };
    let (a, b) = raw.split_once('-').unwrap_or((&raw, &raw));
    let lo = a.parse::<u32>().map_err(|_| BAD)?;
    let hi = b.parse::<u32>().map_err(|_| BAD)?;
    if lo > hi || hi > 64 * 1024 * 1024 {
        return Err(BAD);
    }
    Ok(())
}

pub(super) fn bridge(port: u16, key: &str) -> Value {
    json!({"protocol":"socks","tag":"bridge","listen":"127.0.0.1","port":port,
        "settings":{"auth":"password","accounts":[{"user":"throne","pass":key}],"udp":true,"ip":"127.0.0.1"}})
}

pub(super) fn egress(port: u16, key: &str) -> Value {
    json!({"tag":"return","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":port,
        "users":[{"user":"throne","pass":key}]}]}})
}
