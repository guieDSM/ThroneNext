use crate::{BAD, link::Query, profile};
use serde_json::{Value, json};
use throne_model::*;

fn list(raw: &str) -> Value {
    json!(raw.split(',').map(str::trim).collect::<Vec<_>>())
}

fn awg(v: &mut Value, key: &str, value: &str) -> Result<()> {
    let field = match key {
        "jc" | "jmin" | "jmax" | "s1" | "s2" | "s3" | "s4" => {
            json!(value.parse::<u32>().map_err(|_| BAD)?)
        }
        "h1"
        | "h2"
        | "h3"
        | "h4"
        | "i1"
        | "i2"
        | "i3"
        | "i4"
        | "i5"
        | "header_protection_key"
        | "content_padding_addition"
        | "rekey_after_time"
        | "rekey_timeout"
        | "reject_after_time"
        | "keepalive_timeout"
        | "max_handshake_attempts" => json!(value),
        _ => return Err(BAD),
    };
    v["amnezia_wg"][key] = field;
    Ok(())
}

fn reserved(s: &str) -> Result<Value> {
    let bytes = if s.contains(',')
        || (s.contains('-') && s.bytes().all(|b| b.is_ascii_digit() || b == b'-'))
    {
        s.split([',', '-'])
            .map(|d| d.trim().parse::<u8>().map_err(|_| BAD))
            .collect::<Result<Vec<_>>>()?
    } else {
        decode64(s)?
    };
    if bytes.len() != 3 {
        return Err(BAD);
    }
    Ok(json!(bytes))
}

pub(super) fn link(
    q: &Query,
    server: &str,
    port: u16,
    user: &str,
    name: Option<String>,
) -> Result<Profile> {
    let mut peer = json!({"address":server,"port":port,"public_key":q.get("public_key").or_else(||q.get("peer_public_key")).ok_or(BAD)?});
    let mut v = json!({"type":"wireguard","address":list(q.get("local_address").or_else(||q.get("address")).ok_or(BAD)?),"private_key":q.get("private_key").unwrap_or(user)});
    if let Some(s) = q.get("reserved") {
        peer["reserved"] = reserved(s)?;
    }
    if let Some(s) = q.get("pre_shared_key") {
        peer["pre_shared_key"] = json!(s);
    }
    if let Some(s) = q.get("persistent_keepalive_interval") {
        peer["persistent_keepalive_interval"] = if s.contains('-') {
            json!(s)
        } else {
            json!(s.parse::<u16>().map_err(|_| BAD)?)
        };
    }
    if let Some(s) = q.get("mtu") {
        v["mtu"] = json!(s.parse::<u16>().map_err(|_| BAD)?);
    }
    q.number("workers", "workers", &mut v)?;
    q.put("udp_timeout", "udp_timeout", &mut v);
    if q.flag("enable_amnezia")? {
        v["amnezia_wg"] = json!({});
    }
    if q.get("use_system_interface")
        .is_some_and(|s| s != "false" && s != "0")
    {
        return Err(BAD);
    }
    for k in [
        "jc",
        "jmin",
        "jmax",
        "s1",
        "s2",
        "s3",
        "s4",
        "h1",
        "h2",
        "h3",
        "h4",
        "i1",
        "i2",
        "i3",
        "i4",
        "i5",
        "header_protection_key",
        "content_padding_addition",
        "rekey_after_time",
        "rekey_timeout",
        "reject_after_time",
        "keepalive_timeout",
        "max_handshake_attempts",
    ] {
        if let Some(raw) = q.get(k) {
            awg(&mut v, k, raw)?;
        }
    }
    v["peers"] = json!([peer]);
    profile(v, name)
}

pub(super) fn parse_ini(input: &str) -> Result<Profile> {
    let mut v = json!({"type":"wireguard"});
    let mut peers: Vec<Value> = Vec::new();
    let mut interface = false;
    let mut fields = std::collections::HashSet::new();
    for raw in input.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        text(line, 8192)?;
        if line == "[Interface]" && !interface {
            interface = true;
            continue;
        }
        if !interface {
            return Err(BAD);
        }
        if line == "[Peer]" {
            if peers.len() >= 32 {
                return Err(Error::LimitExceeded);
            }
            fields.clear();
            peers.push(json!({}));
            continue;
        }
        let (key, value) = line.split_once('=').ok_or(BAD)?;
        let key = key.trim().to_ascii_lowercase();
        let value = text(value.trim(), 4096)?;
        if !fields.insert(key.clone()) {
            return Err(BAD);
        }
        if let Some(p) = peers.last_mut() {
            match key.as_str() {
                "publickey" => p["public_key"] = json!(value),
                "presharedkey" => p["pre_shared_key"] = json!(value),
                "allowedips" => p["allowed_ips"] = list(value),
                "endpoint" => {
                    let (addr, port) = value.rsplit_once(':').ok_or(BAD)?;
                    p["address"] = json!(host(addr)?);
                    p["port"] = json!(port.parse::<u16>().map_err(|_| BAD)?);
                }
                "persistentkeepalive" => {
                    p["persistent_keepalive_interval"] =
                        json!(value.parse::<u16>().map_err(|_| BAD)?)
                }
                "reserved" => p["reserved"] = reserved(value)?,
                _ => return Err(BAD),
            }
        } else {
            match key.as_str() {
                "privatekey" => v["private_key"] = json!(value),
                "address" => v["address"] = list(value),
                "mtu" => v["mtu"] = json!(value.parse::<u16>().map_err(|_| BAD)?),
                "dns" => {
                    for addr in value.split(',') {
                        host(addr.trim())?;
                    }
                }
                "listenport" => {
                    value.parse::<u16>().map_err(|_| BAD)?;
                }
                _ => awg(&mut v, &key, value)?,
            }
        }
    }
    v["peers"] = json!(peers);
    profile(v, None)
}
