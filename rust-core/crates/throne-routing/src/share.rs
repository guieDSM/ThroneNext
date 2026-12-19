use crate::{compile::rule_json, normalize, simple::cidr};
use serde_json::{Map, Value, json};
use throne_model::*;

fn target(v: &Value) -> Result<Target> {
    if let Some(id) = v.as_i64() {
        return Target::from_legacy(id);
    }
    serde_json::from_value(v.clone()).map_err(|_| Error::InvalidRoute)
}

pub fn legacy_rule(mut v: Value) -> Result<Rule> {
    let m = v.as_object_mut().ok_or(Error::InvalidRoute)?;
    for (key, alias) in [
        ("method", "reject_method"),
        ("sniffers", "sniffer"),
        ("sniffOverrideDest", "override_destination"),
        ("rejectMethod", "reject_method"),
        ("outboundID", "outbound"),
        ("outbound_id", "outbound"),
    ] {
        if let Some(s) = m.remove(key)
            && m.insert(alias.into(), s).is_some()
        {
            return Err(Error::InvalidRoute);
        }
    }
    if let Some(t) = m.get("type").and_then(Value::as_u64) {
        let k = [
            "custom",
            "simple_address_proxy",
            "simple_address_bypass",
            "simple_address_block",
            "simple_process_name_proxy",
            "simple_process_name_bypass",
            "simple_process_name_block",
            "simple_process_path_proxy",
            "simple_process_path_bypass",
            "simple_process_path_block",
            "simple_address_warp_bypass",
            "simple_process_name_warp_bypass",
            "simple_process_path_warp_bypass",
        ];
        m.insert(
            "type".into(),
            json!(k.get(t as usize).ok_or(Error::InvalidRoute)?),
        );
    }
    if let Some(t) = m.remove("outbound") {
        if t.as_i64() == Some(-4) {
            m.insert("action".into(), json!("hijack-dns"));
        } else if matches!(
            m.get("action").and_then(Value::as_str),
            None | Some("route" | "bypass")
        ) {
            m.insert("outbound".into(), json!(target(&t)?));
        }
    }
    if let Some(list) = m.remove("rules") {
        let nested = list
            .as_array()
            .ok_or(Error::InvalidRoute)?
            .iter()
            .cloned()
            .map(legacy_rule)
            .collect::<Result<Vec<_>>>()?;
        m.insert("rules".into(), json!(nested));
    }
    for key in [
        "network",
        "protocol",
        "inbound",
        "domain",
        "domain_suffix",
        "domain_regex",
        "domain_keyword",
        "source_ip_cidr",
        "ip_cidr",
        "port",
        "port_range",
        "source_port",
        "source_port_range",
        "process_name",
        "process_path",
        "process_path_regex",
        "wifi_ssid",
        "wifi_bssid",
        "rule_set",
        "sniffer",
    ] {
        if let Some(value) = m.get_mut(key) {
            if !value.is_array() {
                *value = Value::Array(vec![value.take()]);
            }
            for item in value.as_array_mut().ok_or(Error::InvalidRoute)? {
                if let Some(s) = item.as_str() {
                    match key {
                        "source_ip_cidr" | "ip_cidr" => *item = json!(cidr(s)?),
                        "port" | "source_port" => {
                            *item = json!(s.parse::<u16>().map_err(|_| Error::InvalidRoute)?)
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    for key in ["ip_version", "override_port"] {
        if let Some(s) = m.get(key).and_then(Value::as_str) {
            m.insert(
                key.into(),
                json!(s.parse::<u16>().map_err(|_| Error::InvalidRoute)?),
            );
        }
    }
    serde_json::from_value(v).map_err(|_| Error::InvalidRoute)
}

fn sets(items: Option<Value>) -> Result<Vec<RuleSet>> {
    let Some(v) = items else {
        return Ok(Vec::new());
    };
    v.as_array()
        .ok_or(Error::InvalidRoute)?
        .iter()
        .map(|item| {
            if item.get("file").is_some() {
                return serde_json::from_value(item.clone()).map_err(|_| Error::InvalidRoute);
            }
            if item["type"] != "local" || item["format"] != "binary" {
                return Err(Error::Unsupported);
            }
            let file = item["path"].as_str().ok_or(Error::InvalidRoute)?;
            let file = file.strip_prefix("rules/").unwrap_or(file);
            Ok(RuleSet {
                tag: item["tag"].as_str().ok_or(Error::InvalidRoute)?.into(),
                file: file.into(),
            })
        })
        .collect()
}

fn optional_bool(m: &mut Map<String, Value>, key: &str) -> Result<Option<bool>> {
    m.remove(key)
        .map(|v| v.as_bool().ok_or(Error::InvalidRoute))
        .transpose()
}

/// Decode the portable subset of raw route objects. Unknown fields fail closed
/// instead of weakening a rule when the profile is saved again.
pub fn from_share(input: &str) -> Result<Route> {
    if input.len() > MAX_DOCUMENT {
        return Err(Error::LimitExceeded);
    }
    let input = input.trim();
    let data = if input.starts_with(['{', '[']) {
        input.as_bytes().to_vec()
    } else {
        let payload = match input.split_once("://") {
            Some((scheme, tail)) if scheme.eq_ignore_ascii_case("throne") => {
                let (op, data) = tail.split_once('/').ok_or(Error::InvalidRoute)?;
                if !op.eq_ignore_ascii_case("route") {
                    return Err(Error::InvalidRoute);
                }
                data
            }
            Some(_) => return Err(Error::InvalidRoute),
            None => input,
        };
        decode64(payload)?
    };
    let root = strict_json(&data, MAX_DOCUMENT)?;
    let mut out = Route {
        name: "Imported".into(),
        ..Route::default()
    };
    let mut m = match root {
        Value::Array(rules) => Map::from_iter([("rules".into(), Value::Array(rules))]),
        Value::Object(mut obj) if obj.contains_key("kind") => {
            if obj.remove("kind") != Some(json!("throne-route-profile"))
                || obj.remove("v") != Some(json!(1))
            {
                return Err(Error::InvalidRoute);
            }
            if let Some(v) = obj.remove("name") {
                out.name = v.as_str().ok_or(Error::InvalidRoute)?.into();
            }
            out.raw = optional_bool(&mut obj, "raw")?.unwrap_or(false);
            out.prevent_modifications =
                optional_bool(&mut obj, "prevent_modifications")?.unwrap_or(false);
            if out.raw {
                if obj
                    .remove("outbound_names")
                    .is_some_and(|v| !v.as_object().is_some_and(Map::is_empty))
                {
                    return Err(Error::Unsupported);
                }
                let raw = obj.remove("route").ok_or(Error::InvalidRoute)?;
                if !obj.is_empty() {
                    return Err(Error::InvalidRoute);
                }
                if let Value::Object(raw) = raw {
                    raw
                } else {
                    return Err(Error::InvalidRoute);
                }
            } else {
                obj
            }
        }
        Value::Object(raw) => {
            out.raw = true;
            raw
        }
        _ => return Err(Error::InvalidRoute),
    };
    let key = if out.raw { "final" } else { "default_outbound" };
    if let Some(v) = m.remove(key) {
        out.default_outbound = target(&v)?;
    }
    out.find_process = optional_bool(&mut m, "find_process")?;
    out.auto_detect_interface = optional_bool(&mut m, "auto_detect_interface")?;
    out.rule_set = sets(m.remove("rule_set"))?;
    let rules = m.remove("rules").unwrap_or_else(|| json!([]));
    if !m.is_empty() {
        return Err(Error::InvalidRoute);
    }
    let Value::Array(rules) = rules else {
        return Err(Error::InvalidRoute);
    };
    if rules.len() > MAX_RULES {
        return Err(Error::LimitExceeded);
    }
    out.rules = rules
        .into_iter()
        .map(legacy_rule)
        .collect::<Result<Vec<_>>>()?;
    normalize(&mut out)?;
    Ok(out)
}

pub fn to_share(route: &Route, link: bool) -> Result<String> {
    let mut r = route.clone();
    normalize(&mut r)?;
    let mut root = json!({"kind":"throne-route-profile","v":1,"name":r.name});
    let mut fields =
        json!({"rules":r.rules.iter().map(|v|rule_json(v,true,false)).collect::<Vec<_>>()});
    if !r.rule_set.is_empty() {
        fields["rule_set"] = json!(r.rule_set);
    }
    if let Some(v) = r.find_process {
        fields["find_process"] = json!(v);
    }
    if let Some(v) = r.auto_detect_interface {
        fields["auto_detect_interface"] = json!(v);
    }
    if r.raw {
        fields["final"] = json!(r.default_outbound);
        root["raw"] = json!(true);
        root["prevent_modifications"] = json!(r.prevent_modifications);
        root["route"] = fields;
    } else {
        root["default_outbound"] = json!(r.default_outbound);
        root.as_object_mut()
            .unwrap()
            .extend(fields.as_object_mut().unwrap().clone());
    }
    let json = serde_json::to_string(&root).map_err(|_| Error::InvalidRoute)?;
    Ok(if link {
        format!("throne://route/{}", encode64(json.as_bytes()))
    } else {
        json
    })
}
