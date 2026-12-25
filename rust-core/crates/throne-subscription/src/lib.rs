//! Bounded decoders for profile and subscription formats.
#![forbid(unsafe_code)]

mod clash;
mod export;
mod link;
mod wireguard;

pub use link::parse_link;
use serde_json::{Value, json};
use std::collections::HashSet;
use throne_config::{from_value, normalize};
use throne_model::*;
use url::Url;

const BAD: Error = Error::InvalidSubscription;

/// A failed row fails the whole refresh so an incomplete document cannot delete
/// existing servers. Format detection unwraps base64 only once.
pub fn parse(input: &str) -> Result<Vec<Profile>> {
    if input.len() > MAX_DOCUMENT {
        return Err(Error::LimitExceeded);
    }
    let raw = input.trim_start_matches('\u{feff}').trim();
    if raw.is_empty() {
        return Err(BAD);
    }
    let mut result = Vec::new();
    if raw.starts_with(['[', '{']) || raw.contains("://") || raw.contains("proxies:") {
        document(raw, &mut result)?;
    } else {
        let b64: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let bytes = decode64(&b64)?;
        let raw = std::str::from_utf8(&bytes).map_err(|_| BAD)?;
        document(raw.trim(), &mut result)?;
    }
    if result.is_empty() {
        return Err(BAD);
    }
    Ok(result)
}

pub fn parse_remote(input: &str) -> Result<Vec<Profile>> {
    let entries = parse(input)?;
    for entry in &entries {
        if matches!(
            entry.kind,
            Protocol::Direct
                | Protocol::Chain
                | Protocol::Autoselector
                | Protocol::Tailscale
                | Protocol::SingConfig
                | Protocol::XrayConfig
        ) || matches!(
            entry.settings["protocol"].as_str(),
            Some("freedom" | "blackhole")
        ) {
            return Err(Error::Unsupported);
        }
        check_remote(&entry.settings)?;
    }
    Ok(entries)
}

fn check_remote(v: &Value) -> Result<()> {
    match v {
        Value::Object(m) => {
            for (key, value) in m {
                if matches!(
                    key.as_str(),
                    "bind_interface" | "inet4_bind_address" | "inet6_bind_address" | "reuse_addr"
                ) {
                    return Err(Error::Unsupported);
                }
                if matches!(key.as_str(), "server" | "address")
                    && let Some(addr) = value.as_str()
                {
                    let name = host(addr)?;
                    match name.parse::<std::net::IpAddr>() {
                        Ok(ip) if !public_ip(ip) => return Err(BAD),
                        Err(_)
                            if !name.contains('.')
                                || [
                                    ".localhost",
                                    ".local",
                                    ".internal",
                                    ".home.arpa",
                                    ".onion",
                                ]
                                .iter()
                                .any(|s| name.ends_with(s)) =>
                        {
                            return Err(BAD);
                        }
                        _ => {}
                    }
                }
                check_remote(value)?;
            }
        }
        Value::Array(a) => {
            for child in a {
                check_remote(child)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn push(result: &mut Vec<Profile>, p: Profile) -> Result<()> {
    if result.len() >= MAX_PROFILES {
        return Err(Error::LimitExceeded);
    }
    result.push(p);
    Ok(())
}

fn document(raw: &str, result: &mut Vec<Profile>) -> Result<()> {
    if raw.starts_with("[Interface]")
        || (raw.starts_with('#') && raw.contains("[Interface]") && raw.contains("[Peer]"))
    {
        return push(result, wireguard::parse_ini(raw)?);
    }
    if raw.starts_with(['{', '[']) {
        let value = strict_json(raw.as_bytes(), MAX_DOCUMENT)?;
        return json_entries(value, result);
    }
    if raw.lines().any(|l| l.trim_start().starts_with("proxies:")) {
        return clash::parse(raw, result);
    }
    for line in raw
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with(['#', ';']) && !s.starts_with("//"))
    {
        push(result, parse_link(line)?)?;
    }
    Ok(())
}

fn json_entries(v: Value, result: &mut Vec<Profile>) -> Result<()> {
    match v {
        Value::Array(a) => {
            for item in a {
                if let Some(s) = item.as_str() {
                    push(result, parse_link(s)?)?;
                } else {
                    push(result, from_value(item)?)?;
                }
            }
        }
        Value::Object(mut root) if root.contains_key("servers") && root.contains_key("version") => {
            if root["version"] != 1 {
                return Err(BAD);
            }
            let Some(Value::Array(list)) = root.remove("servers") else {
                return Err(BAD);
            };
            for mut item in list {
                let m = item.as_object_mut().ok_or(BAD)?;
                for k in ["id", "bytes_used", "bytes_remaining"] {
                    m.remove(k);
                }
                if let Some(opts) = m.remove("plugin_opts").or_else(|| m.remove("plugin-opts"))
                    && opts != ""
                {
                    m.insert("plugin_opts".into(), opts);
                }
                if m.get("plugin") == Some(&json!("")) {
                    m.remove("plugin");
                }
                m.insert("type".into(), json!("shadowsocks"));
                push(result, from_value(item)?)?;
            }
        }
        Value::Object(mut m)
            if (m.contains_key("outbounds") || m.contains_key("endpoints"))
                && m.keys()
                    .all(|k| matches!(k.as_str(), "outbounds" | "endpoints" | "remarks"))
                && !m
                    .get("outbounds")
                    .and_then(Value::as_array)
                    .is_some_and(|a| {
                        a.iter()
                            .any(|v| matches!(v["type"].as_str(), Some("selector" | "urltest")))
                    }) =>
        {
            for key in ["outbounds", "endpoints"] {
                let Some(v) = m.remove(key) else {
                    continue;
                };
                let Value::Array(items) = v else {
                    return Err(BAD);
                };
                for item in items {
                    if matches!(item["type"].as_str(), Some("direct" | "block" | "dns"))
                        || matches!(
                            item["protocol"].as_str(),
                            Some("freedom" | "blackhole" | "dns" | "loopback")
                        )
                    {
                        continue;
                    }
                    push(result, from_value(item)?)?;
                }
            }
        }
        _ => push(result, from_value(v)?)?,
    }
    Ok(())
}

/// Prefer interoperable links and preserve unrepresentable options using
/// the native share object.
pub fn export(profiles: &[Profile], links: bool, base64: bool) -> Result<Secret> {
    if profiles.is_empty() || profiles.len() > MAX_PROFILES {
        return Err(BAD);
    }
    let mut data = Secret(String::new());
    if !links {
        data.0.push('[');
    }
    for (i, p) in profiles.iter().enumerate() {
        if i > 0 {
            data.0.push(if links { '\n' } else { ',' });
        }
        if links {
            data.0.push_str(&export::link(p)?);
        } else {
            data.0.push_str(&serde_json::to_string(p).map_err(|_| BAD)?);
        }
        if data.0.len() >= MAX_DOCUMENT {
            return Err(Error::LimitExceeded);
        }
    }
    if !links {
        data.0.push(']');
    }
    if base64 {
        use base64::{Engine, engine::general_purpose::STANDARD};
        data = Secret(STANDARD.encode(&data.0));
    }
    if data.0.len() > MAX_DOCUMENT {
        return Err(Error::LimitExceeded);
    }
    Ok(data)
}

/// Parse a deep link without performing network requests or changing storage.
pub fn sources(link: &str) -> Result<Vec<(Secret, String)>> {
    let (prefix, data) = link.split_once("://").ok_or(BAD)?;
    if !prefix.eq_ignore_ascii_case("throne") {
        return Err(BAD);
    }
    let (op, b64) = data.split_once('/').ok_or(BAD)?;
    let batch = op.eq_ignore_ascii_case("remoteroute");
    if !batch && !op.eq_ignore_ascii_case("addsub") {
        return Err(BAD);
    }
    let bytes = decode64(b64)?;
    let raw = std::str::from_utf8(&bytes).map_err(|_| BAD)?;
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    for line in raw.lines() {
        if result.len() >= if batch { 32 } else { 1 } {
            return Err(Error::LimitExceeded);
        }
        text(line, 8192)?;
        let mut url = Url::parse(line).map_err(|_| BAD)?;
        let name = link::decode(url.fragment().or_else(|| url.host_str()).ok_or(BAD)?)?;
        text(&name, 256)?;
        url.set_fragment(None);
        remote_url(url.as_str())?;
        if seen.insert(url.to_string()) {
            result.push((Secret(url.into()), name));
        }
    }
    if result.is_empty() {
        return Err(BAD);
    }
    Ok(result)
}

fn profile(v: Value, name: Option<String>) -> Result<Profile> {
    let mut p = from_value(v)?;
    if let Some(name) = name.filter(|s| !s.is_empty()) {
        p.name = name;
        normalize(&mut p)?;
    }
    Ok(p)
}

pub fn refresh_due(
    now: i64,
    last_success: i64,
    minutes: u32,
    since_attempt: Option<std::time::Duration>,
) -> bool {
    minutes >= 30
        && since_attempt.is_none_or(|v| v.as_secs() >= 300)
        && (last_success <= 0
            || last_success > now
            || now.saturating_sub(last_success) >= i64::from(minutes) * 60)
}
