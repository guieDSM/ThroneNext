use crate::{normalize, uses_process};
use ipnet::IpNet;
use serde_json::{Value, json};
use throne_model::*;

pub(crate) fn rule_json(r: &Rule, share: bool, nested: bool) -> Value {
    let mut v = serde_json::to_value(r).expect("rule fields are JSON-compatible");
    let fields = v.as_object_mut().expect("rule is an object");
    fields.retain(|_, v| {
        !v.is_null() && v != false && v != "" && !v.as_array().is_some_and(Vec::is_empty)
    });
    if !share {
        fields.remove("name");
        if r.mode.is_none() {
            fields.remove("type");
        }
        if let Some(t) = r.outbound {
            fields.insert("outbound".into(), json!(t.tag()));
        }
        if let Some(method) = fields.remove("reject_method") {
            fields.insert("method".into(), method);
        }
    }
    if nested {
        fields.remove("action");
    }
    if !r.rules.is_empty() {
        fields.insert(
            "rules".into(),
            Value::Array(
                r.rules
                    .iter()
                    .map(|inner| rule_json(inner, share, true))
                    .collect(),
            ),
        );
    }
    v
}

pub fn compile(route: &Route, tun: bool, stats: bool, dns_in: bool) -> Result<Value> {
    let mut route = route.clone();
    normalize(&mut route)?;
    let locked = route.prevent_modifications;
    let mut rules = Vec::with_capacity(route.rules.len() + 4);
    if !locked {
        if !route.rules.iter().any(|r| r.action == Action::Sniff) {
            rules.push(json!({"action":"sniff"}));
        }
        if !route
            .rules
            .iter()
            .any(|r| r.action == Action::HijackDns && r.protocol.iter().any(|s| s == "dns"))
        {
            rules.push(json!({"protocol":"dns","action":"hijack-dns"}));
        }
        if dns_in {
            rules.push(json!({"inbound":"dns-in","action":"hijack-dns"}));
        }
    }
    rules.extend(route.rules.iter().map(|r| rule_json(r, false, false)));
    let final_tag = if route.default_outbound == Target::BLOCK {
        rules.push(json!({"action":"reject"}));
        "direct".into()
    } else {
        route.default_outbound.tag()
    };
    let mut out = json!({"rules":rules,"final":final_tag});
    if !route.rule_set.is_empty() {
        if route.rule_set.iter().any(|s| s.file.is_empty()) {
            return Err(Error::NotFound);
        }
        out["rule_set"]=Value::Array(route.rule_set.iter().map(|s|json!({
            "type":"local","tag":s.tag,"format":"binary","path":format!("rules/{}",s.file)
        })).collect());
    }
    if let Some(find) = route
        .find_process
        .or_else(|| (uses_process(&route.rules) || (stats && !locked)).then_some(true))
    {
        out["find_process"] = find.into();
    }
    if let Some(auto) = route
        .auto_detect_interface
        .or_else(|| (tun && !locked).then_some(true))
    {
        out["auto_detect_interface"] = auto.into();
    }
    if !locked {
        out["default_domain_resolver"] = json!("dns-direct");
    }
    Ok(out)
}

/// Project only selectors which are meaningful at DNS time. Dropping a port or
/// an inversion could accidentally send an unrelated query to the direct server.
pub fn dns_rules(route: &Route) -> Vec<Value> {
    let mut out = Vec::new();
    for r in &route.rules {
        if r.invert
            || r.mode.is_some()
            || !matches!(r.action, Action::Route | Action::Bypass)
            || !r.port.is_empty()
            || !r.port_range.is_empty()
            || !r.source_port.is_empty()
            || !r.source_port_range.is_empty()
            || !r.inbound.is_empty()
            || !r.network.is_empty()
            || !r.protocol.is_empty()
            || r.ip_version.is_some()
            || !r.source_ip_cidr.is_empty()
            || r.source_ip_is_private
            || !r.ip_cidr.is_empty()
            || r.ip_is_private
            || r.rule_set.iter().any(|s| !s.starts_with("geosite-"))
            || !r.wifi_ssid.is_empty()
            || !r.wifi_bssid.is_empty()
        {
            continue;
        }
        let server = if r.outbound == Some(Target::DIRECT) {
            "dns-direct"
        } else {
            "dns-remote"
        };
        let mut rule = rule_json(r, false, false);
        let Some(m) = rule.as_object_mut() else {
            continue;
        };
        if let Some(sets) = m.remove("rule_set") {
            let has_process = m.keys().any(|k| {
                matches!(
                    k.as_str(),
                    "process_name" | "process_path" | "process_path_regex"
                )
            });
            if !has_process {
                out.push(json!({"rule_set": sets, "server": server}));
            }
        }
        m.retain(|key, _| {
            matches!(
                key.as_str(),
                "domain"
                    | "domain_suffix"
                    | "domain_keyword"
                    | "domain_regex"
                    | "process_name"
                    | "process_path"
                    | "process_path_regex"
            )
        });
        if m.is_empty() {
            continue;
        }
        m.insert("server".into(), server.into());
        out.push(rule);
    }
    out
}

/// DNS rule-set selectors are separate rules: combining them with a domain
/// selector in a single rule would require both conditions to match.
pub fn answer_rules(entries: &[DnsAnswer], route: Option<&Route>) -> Result<Vec<Value>> {
    if entries.len() > 128 {
        return Err(Error::LimitExceeded);
    }
    let mut result = Vec::new();
    let mut bytes = 512 * 1024usize;
    let mut selectors = MAX_RULES;
    let mut patterns = crate::MAX_PATTERNS;
    for entry in entries {
        selectors = selectors
            .checked_sub(entry.selectors.len())
            .ok_or(Error::LimitExceeded)?;
        if entry.ipv4.is_none() && entry.ipv6.is_none() {
            return Err(Error::InvalidConfig);
        }
        let mut domains = serde_json::Map::new();
        let mut sets = Vec::new();
        for raw in &entry.selectors {
            bytes = bytes.checked_sub(raw.len()).ok_or(Error::LimitExceeded)?;
            let Some(line) = crate::parse_line(raw, Target::DIRECT)? else {
                continue;
            };
            patterns = patterns
                .checked_sub(line.domain_regex.len())
                .ok_or(Error::LimitExceeded)?;
            if !line.ip_cidr.is_empty()
                || !line.process_name.is_empty()
                || !line.process_path.is_empty()
            {
                return Err(Error::InvalidConfig);
            }
            for tag in line.rule_set {
                if !crate::token(&tag)
                    || route.is_some_and(|r| !r.rule_set.iter().any(|s| s.tag == tag))
                {
                    return Err(Error::InvalidConfig);
                }
                sets.push(tag);
            }
            for (key, values) in [
                ("domain", line.domain),
                ("domain_suffix", line.domain_suffix),
                ("domain_regex", line.domain_regex),
                ("domain_keyword", line.domain_keyword),
            ] {
                if !values.is_empty() {
                    let list = domains
                        .entry(key)
                        .or_insert_with(|| Value::Array(Vec::new()));
                    list.as_array_mut()
                        .ok_or(Error::Internal)?
                        .extend(values.into_iter().map(Value::String));
                }
            }
        }
        if domains.is_empty() && sets.is_empty() {
            return Err(Error::InvalidConfig);
        }
        let mut append = |mut rule: Value| {
            rule["action"] = "predefined".into();
            rule["rcode"] = "NOERROR".into();
            if let Some(ip) = entry.ipv4 {
                rule["query_type"] = "A".into();
                rule["answer"] = format!("*. 60 IN A {ip}").into();
                result.push(rule.clone());
            }
            if let Some(ip) = entry.ipv6 {
                rule["query_type"] = "AAAA".into();
                rule["answer"] = format!("*. 60 IN AAAA {ip}").into();
                result.push(rule);
            }
        };
        if !sets.is_empty() {
            append(json!({"rule_set":sets}));
        }
        if !domains.is_empty() {
            append(Value::Object(domains));
        }
    }
    Ok(result)
}

fn overlaps(a: &IpNet, b: &IpNet) -> bool {
    a.contains(b) || b.contains(a)
}

/// An OS bypass preempts engine routing, so a conflicting rule always wins.
pub fn tun_exclusions(route: &Route, tun: &Tun) -> Result<Vec<IpNet>> {
    let mut result = vec![
        "127.0.0.0/8".parse().unwrap(),
        "::1/128".parse().unwrap(),
        "255.255.255.255/32".parse().unwrap(),
    ];
    let mut claims = Vec::new();
    let mut candidates = Vec::new();
    let mut broad = false;
    let mut pending: Vec<_> = route
        .rules
        .iter()
        .map(|r| (r, r.outbound != Some(Target::DIRECT)))
        .collect();
    while let Some((rule, non_direct)) = pending.pop() {
        if non_direct && matches!(rule.action, Action::Route | Action::Bypass | Action::Reject) {
            broad |= rule.ip_is_private || rule.invert || !rule.rule_set.is_empty();
            claims.extend(&rule.ip_cidr);
        }
        for sub in &rule.rules {
            pending.push((sub, non_direct));
        }
        if tun.bypass_direct && !non_direct {
            let only = Rule {
                ip_cidr: rule.ip_cidr.clone(),
                name: rule.name.clone(),
                kind: rule.kind.clone(),
                outbound: Some(Target::DIRECT),
                ..Rule::default()
            };
            if rule == &only {
                candidates.extend(&rule.ip_cidr);
            }
        }
    }
    if tun.bypass_private {
        for s in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "224.0.0.0/4",
        ] {
            candidates.push(s.parse().map_err(|_| Error::InvalidConfig)?);
        }
        if tun.ipv6.is_some() {
            for s in ["fe80::/10", "ff00::/8"] {
                candidates.push(s.parse().map_err(|_| Error::InvalidConfig)?);
            }
        }
    }
    let addresses: Vec<IpNet> = std::iter::once(&tun.ipv4)
        .chain(&tun.ipv6)
        .map(|s| s.parse().map_err(|_| Error::InvalidConfig))
        .collect::<Result<_>>()?;
    claims.extend(addresses);
    if !broad {
        if claims.len().saturating_mul(candidates.len()) > 2_000_000 {
            return Err(Error::LimitExceeded);
        }
        result.extend(
            candidates
                .into_iter()
                .filter(|n| !claims.iter().any(|c| overlaps(c, n))),
        );
    }
    result.sort_unstable();
    result.dedup();
    Ok(result)
}
