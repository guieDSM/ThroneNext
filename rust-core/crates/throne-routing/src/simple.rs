use crate::{matcher::covered_by_suffix, normalize};
use ipnet::IpNet;
use std::net::IpAddr;
use throne_model::*;
use url::Url;

pub(crate) fn cidr(raw: &str) -> Result<IpNet> {
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(ip.into());
    }
    raw.parse::<IpNet>()
        .map(|v| v.trunc())
        .map_err(|_| Error::InvalidRoute)
}

pub fn parse_line(raw: &str, target: Target) -> Result<Option<Rule>> {
    let raw = raw.trim();
    if raw.is_empty() || raw.starts_with('#') {
        return Ok(None);
    }
    text(raw, 2048)?;
    let mut r = Rule {
        outbound: Some(target),
        ..Rule::default()
    };
    let (key, value) = if raw.starts_with("https://") || raw.starts_with("http://") {
        let url = Url::parse(raw).map_err(|_| Error::InvalidUrl)?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(Error::InvalidUrl);
        }
        let name = url
            .host_str()
            .ok_or(Error::InvalidUrl)?
            .trim_matches(['[', ']'])
            .to_owned();
        (
            if name.parse::<IpAddr>().is_ok() {
                "ip"
            } else {
                "suffix"
            }
            .to_string(),
            name,
        )
    } else if cidr(raw).is_ok() {
        ("ip".into(), raw.to_owned())
    } else if let Some((k, v)) = raw.split_once(':') {
        (k.trim().to_ascii_lowercase(), v.trim().to_owned())
    } else {
        ("suffix".into(), raw.to_owned())
    };
    text(&value, 2048)?;
    match key.as_str() {
        "domain" => r.domain.push(domain(&value)?),
        "suffix" | "domain_suffix" => r.domain_suffix.push(domain(
            value.trim_start_matches("*.").trim_start_matches('.'),
        )?),
        "keyword" | "domain_keyword" => r.domain_keyword.push(value),
        "regex" | "domain_regex" => {
            crate::regex(&value)?;
            r.domain_regex.push(value);
        }
        "ip" | "cidr" | "ip_cidr" => r.ip_cidr.push(cidr(&value)?),
        "ruleset" | "rule_set" => r.rule_set.push(value),
        "processname" | "process_name" if !value.contains(['/', '\\']) => {
            r.process_name.push(value)
        }
        "processpath" | "process_path" => r.process_path.push(value),
        _ => return Err(Error::InvalidRoute),
    }
    let family = if !r.process_path.is_empty() {
        "process_path"
    } else if !r.process_name.is_empty() {
        "process_name"
    } else {
        "address"
    };
    let action = match target {
        Target::DIRECT => "bypass",
        Target::PROXY => "proxy",
        Target::BLOCK => "block",
        Target::WARP => "warp_bypass",
        _ => "custom",
    };
    r.kind = format!("simple_{family}_{action}");
    Ok(Some(r))
}

fn covers(old: &Rule, new: &Rule) -> bool {
    if old.outbound != Some(Target::DIRECT)
        || old.action != Action::Route
        || old.invert
        || old.mode.is_some()
    {
        return false;
    }
    let mut only = Rule {
        outbound: old.outbound,
        name: old.name.clone(),
        kind: old.kind.clone(),
        ..Rule::default()
    };
    if let Some(name) = new.process_name.first() {
        only.process_name.clone_from(&old.process_name);
        return &only == old
            && old
                .process_name
                .iter()
                .any(|v| v.eq_ignore_ascii_case(name));
    }
    if let Some(path) = new.process_path.first() {
        only.process_path.clone_from(&old.process_path);
        return &only == old
            && old.process_path.iter().any(|v| {
                v.replace('\\', "/")
                    .eq_ignore_ascii_case(&path.replace('\\', "/"))
            });
    }
    only.domain.clone_from(&old.domain);
    only.domain_suffix.clone_from(&old.domain_suffix);
    only.ip_cidr.clone_from(&old.ip_cidr);
    only.domain_keyword.clone_from(&old.domain_keyword);
    only.domain_regex.clone_from(&old.domain_regex);
    only.rule_set.clone_from(&old.rule_set);
    if &only != old {
        return false;
    }
    if let Some(name) = new.domain.first().or_else(|| new.domain_suffix.first()) {
        return old
            .domain_suffix
            .iter()
            .any(|suffix| covered_by_suffix(name, suffix))
            || (!new.domain.is_empty() && old.domain.contains(name));
    }
    if let Some(net) = new.ip_cidr.first() {
        return old.ip_cidr.iter().any(|n| n.contains(net));
    }
    old == new
}

pub fn apply_exceptions(route: &mut Route, lines: &[String], remove: bool) -> Result<usize> {
    if route.prevent_modifications {
        return Err(Error::Conflict);
    }
    if lines.is_empty() || lines.len() > 256 {
        return Err(Error::LimitExceeded);
    }
    let mut next = route.clone();
    normalize(&mut next)?;
    let mut changed = 0;
    for line in lines {
        let Some(mut rule) = parse_line(line, Target::DIRECT)? else {
            continue;
        };
        rule.name = "Quick route".into();
        if remove {
            let n = next.rules.len();
            next.rules.retain(|r| r != &rule);
            changed += n - next.rules.len();
        } else if !next.rules.iter().any(|old| covers(old, &rule)) {
            next.rules.insert(0, rule);
            changed += 1;
        }
    }
    normalize(&mut next)?;
    *route = next;
    Ok(changed)
}

pub fn validate_capture(mut capture: Capture, site: &str) -> Result<Capture> {
    if capture.events.len() > 100 || capture.observed.len() > 100 {
        return Err(Error::LimitExceeded);
    }
    capture.site = host(&capture.site)?;
    if capture.site != host(site)? {
        return Err(Error::Conflict);
    }
    for name in capture
        .observed
        .iter_mut()
        .chain(capture.events.iter_mut().map(|v| &mut v.host))
    {
        *name = host(name)?;
    }
    Ok(capture)
}
