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
            let object = item.as_object().ok_or(Error::InvalidRoute)?;
            let tag = item["tag"].as_str().ok_or(Error::InvalidRoute)?.to_owned();
            if item["format"] != "binary" {
                return Err(Error::Unsupported);
            }
            if item["type"] == "remote" {
                if object
                    .keys()
                    .any(|k| !matches!(k.as_str(), "type" | "tag" | "format" | "url"))
                {
                    return Err(Error::Unsupported);
                }
                let url = item["url"].as_str().ok_or(Error::InvalidRoute)?;
                remote_url(url)?;
                return Ok(RuleSet {
                    tag,
                    file: String::new(),
                    origin: Some(Secret(url.into())),
                });
            }
            if item["type"] != "local"
                || object
                    .keys()
                    .any(|k| !matches!(k.as_str(), "type" | "tag" | "format" | "path"))
            {
                return Err(Error::Unsupported);
            }
            let file = item["path"].as_str().ok_or(Error::InvalidRoute)?;
            let file = file.strip_prefix("rules/").unwrap_or(file);
            Ok(RuleSet {
                tag,
                file: file.into(),
                origin: None,
            })
        })
        .collect()
}

/// The legacy catalogue supplies geo tags without an explicit rule_set
/// declaration. Only known families can resolve to package-local basenames.
/// URL literals stay in the encrypted editor data until explicitly installed.
pub fn legacy_assets(route: &mut Route) -> Result<()> {
    let mut declared: std::collections::HashSet<_> =
        route.rule_set.iter().map(|s| s.tag.clone()).collect();
    let mut urls: std::collections::HashMap<_, _> = route
        .rule_set
        .iter()
        .filter_map(|s| {
            s.origin
                .as_ref()
                .map(|origin| (origin.0.clone(), s.tag.clone()))
        })
        .collect();
    let mut pending: Vec<_> = route.rules.iter_mut().collect();
    while let Some(rule) = pending.pop() {
        pending.extend(&mut rule.rules);
        for tag in &mut rule.rule_set {
            if declared.contains(tag) {
                continue;
            }
            if tag.starts_with("https://") {
                if let Some(existing) = urls.get(tag) {
                    tag.clone_from(existing);
                    continue;
                }
                let url = remote_url(tag)?;
                if !url.path().ends_with(".srs") {
                    return Err(Error::InvalidRoute);
                }
                let key = format!("legacy-https-{}", urls.len() + 1);
                if !declared.insert(key.clone()) {
                    return Err(Error::Conflict);
                }
                urls.insert(tag.clone(), key.clone());
                let origin = std::mem::replace(tag, key.clone());
                route.rule_set.push(RuleSet {
                    tag: key,
                    file: String::new(),
                    origin: Some(Secret(origin)),
                });
            } else if tag.starts_with("geosite-")
                || tag.starts_with("geoip-")
                || tag == "throne-adblocksingbox"
            {
                let file = format!("{tag}.srs");
                crate::asset_name(&file)?;
                declared.insert(tag.clone());
                route.rule_set.push(RuleSet {
                    tag: tag.clone(),
                    file,
                    origin: None,
                });
            }
            if route.rule_set.len() > 256 {
                return Err(Error::LimitExceeded);
            }
        }
    }
    Ok(())
}

fn optional_bool(m: &mut Map<String, Value>, key: &str) -> Result<Option<bool>> {
    m.remove(key)
        .map(|v| v.as_bool().ok_or(Error::InvalidRoute))
        .transpose()
}

/// Decode the portable subset of raw route objects. Unknown fields fail closed
/// instead of weakening a rule when the profile is saved again.
pub fn from_share(input: &str) -> Result<Route> {
    parse_root(decode(input)?)
}

fn decode(input: &str) -> Result<Value> {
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
    strict_json(&data, MAX_DOCUMENT)
}

fn parse_root(root: Value) -> Result<Route> {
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
    legacy_assets(&mut out)?;
    normalize(&mut out)?;
    Ok(out)
}

pub fn to_share(route: &Route, link: bool) -> Result<String> {
    format_share(share_object(route)?, link)
}

fn share_object(route: &Route) -> Result<Value> {
    let mut r = route.clone();
    normalize(&mut r)?;
    let mut root = json!({"kind":"throne-route-profile","v":1,"name":r.name});
    let mut fields =
        json!({"rules":r.rules.iter().map(|v|rule_json(v,true,false)).collect::<Vec<_>>()});
    if !r.rule_set.is_empty() {
        for set in &mut r.rule_set {
            if set.file.is_empty() {
                return Err(Error::NotFound);
            }
            // A URL may contain an access token. Share only the local binding.
            set.origin = None;
        }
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
    Ok(root)
}

fn format_share(root: Value, link: bool) -> Result<String> {
    let json = serde_json::to_string(&root).map_err(|_| Error::InvalidRoute)?;
    if json.len() > MAX_DOCUMENT || (link && json.len() > MAX_DOCUMENT * 3 / 4 - 64) {
        return Err(Error::LimitExceeded);
    }
    Ok(if link {
        format!("throne://route/{}", encode64(json.as_bytes()))
    } else {
        json
    })
}

fn visit_targets(
    value: &mut Value,
    update: &mut impl FnMut(&mut Value) -> Result<()>,
) -> Result<()> {
    match value {
        Value::Object(object) => {
            for (key, field) in object {
                match key.as_str() {
                    "outbound" | "outbound_id" | "outboundID" | "final" | "default_outbound" => {
                        update(field)?
                    }
                    "route" | "rules" => visit_targets(field, update)?,
                    _ => (),
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                visit_targets(item, update)?;
            }
        }
        _ => (),
    }
    Ok(())
}

fn builtin(name: &str) -> bool {
    matches!(name, "proxy" | "direct" | "block" | "warp-bypass")
}

/// Portable names belong to the receiver's catalog. Ambiguous or missing names
/// must not silently fall back to another outbound.
pub fn from_share_named(input: &str, mut find: impl FnMut(&str) -> Result<Id>) -> Result<Route> {
    let mut root = decode(input)?;
    let mut mapping = Map::new();
    if root["kind"] == "throne-route-profile"
        && root["raw"] == true
        && let Some(map) = root
            .as_object_mut()
            .and_then(|m| m.remove("outbound_names"))
    {
        let Value::Object(names) = map else {
            return Err(Error::InvalidRoute);
        };
        if names.len() > MAX_RULES + 1 {
            return Err(Error::LimitExceeded);
        }
        for (key, name) in &names {
            let id = key.parse::<Id>().map_err(|_| Error::InvalidRoute)?;
            if id < 0 || key != &id.to_string() {
                return Err(Error::InvalidRoute);
            }
            text(name.as_str().ok_or(Error::InvalidRoute)?, 256)?;
        }
        mapping = names;
    }
    let mut cache = std::collections::HashMap::new();
    visit_targets(&mut root, &mut |value| {
        let name = if let Some(key) = value.as_i64().filter(|id| *id >= 0) {
            if mapping.is_empty() {
                return Ok(());
            }
            mapping
                .get(&key.to_string())
                .and_then(Value::as_str)
                .ok_or(Error::InvalidRoute)?
        } else if let Some(name) = value.as_str().filter(|s| !builtin(s)) {
            text(name, 256)?
        } else {
            return Ok(());
        };
        let id = if let Some(id) = cache.get(name) {
            *id
        } else {
            let id = find(name)?;
            if id < 0 {
                return Err(Error::InvalidRoute);
            }
            cache.insert(name.to_owned(), id);
            id
        };
        *value = json!(id);
        Ok(())
    })?;
    parse_root(root)
}

pub fn to_share_named(
    route: &Route,
    link: bool,
    mut name: impl FnMut(Id) -> Result<String>,
) -> Result<String> {
    let mut root = share_object(route)?;
    let mut names = Map::new();
    visit_targets(&mut root, &mut |value| {
        if let Some(id) = value.as_i64().filter(|id| *id >= 0) {
            let key = id.to_string();
            if !names.contains_key(&key) {
                let label = name(id)?;
                text(&label, 256)?;
                if !route.raw && builtin(&label) {
                    return Err(Error::Conflict);
                }
                names.insert(key.clone(), json!(label));
            }
            if !route.raw {
                *value = names[&key].clone();
            }
        }
        Ok(())
    })?;
    if route.raw {
        root["outbound_names"] = Value::Object(names);
    }
    format_share(root, link)
}
