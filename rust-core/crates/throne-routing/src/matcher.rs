use crate::{normalize, ports, regex};
use std::net::IpAddr;
use throne_model::*;

#[derive(Clone, Copy, PartialEq)]
enum Hit {
    Yes,
    No,
    Unknown,
}
use Hit::*;

impl Hit {
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (No, _) | (_, No) => No,
            (Unknown, _) | (_, Unknown) => Unknown,
            _ => Yes,
        }
    }
    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Yes, _) | (_, Yes) => Yes,
            (Unknown, _) | (_, Unknown) => Unknown,
            _ => No,
        }
    }
    fn invert(self) -> Self {
        match self {
            Yes => No,
            No => Yes,
            Unknown => Unknown,
        }
    }
}

fn known<T>(v: Option<T>, f: impl FnOnce(T) -> bool) -> Hit {
    match v {
        Some(t) => {
            if f(t) {
                Yes
            } else {
                No
            }
        }
        None => Unknown,
    }
}

pub(crate) fn covered_by_suffix(name: &str, suffix: &str) -> bool {
    name == suffix
        || name
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local(),
        IpAddr::V6(v) => v.is_loopback() || v.is_unique_local() || v.is_unicast_link_local(),
    }
}

fn port_hit(list: &[u16], ranges: &[String], value: Option<u16>) -> Hit {
    if list.is_empty() && ranges.is_empty() {
        return Yes;
    }
    known(value, |p| {
        list.contains(&p)
            || ranges
                .iter()
                .any(|range| ports(range).is_ok_and(|(a, b)| (a..=b).contains(&p)))
    })
}

fn check(r: &Rule, p: &Probe) -> Result<Hit> {
    let mut hit = Yes;
    if let Some(mode) = r.mode {
        hit = if mode == Logic::And { Yes } else { No };
        for rule in &r.rules {
            let v = check(rule, p)?;
            hit = if mode == Logic::And {
                hit.and(v)
            } else {
                hit.or(v)
            };
        }
    } else {
        let mut destination = None;
        if !r.domain.is_empty()
            || !r.domain_suffix.is_empty()
            || !r.domain_keyword.is_empty()
            || !r.domain_regex.is_empty()
        {
            destination = Some(known(p.domain.as_deref(), |name| {
                r.domain.iter().any(|v| name == v)
                    || r.domain_suffix.iter().any(|v| covered_by_suffix(name, v))
                    || r.domain_keyword
                        .iter()
                        .any(|v| name.contains(&v.to_lowercase()))
                    || r.domain_regex
                        .iter()
                        .any(|v| regex(v).is_ok_and(|re| re.is_match(name)))
            }));
        }
        if r.ip_is_private || !r.ip_cidr.is_empty() {
            destination = Some(destination.unwrap_or(No).or(known(p.ip, |ip| {
                (r.ip_is_private && private(ip)) || r.ip_cidr.iter().any(|net| net.contains(&ip))
            })));
        }
        if !r.rule_set.is_empty() {
            destination = Some(destination.unwrap_or(No).or(Unknown));
        }
        hit = hit.and(destination.unwrap_or(Yes));
        if let Some(version) = r.ip_version {
            hit = hit.and(known(p.ip, |ip| ip.is_ipv4() == (version == 4)));
        }
        if r.source_ip_is_private || !r.source_ip_cidr.is_empty() {
            hit = hit.and(known(p.source_ip, |ip| {
                (r.source_ip_is_private && private(ip))
                    || r.source_ip_cidr.iter().any(|net| net.contains(&ip))
            }));
        }
        hit = hit
            .and(port_hit(&r.port, &r.port_range, p.port))
            .and(port_hit(
                &r.source_port,
                &r.source_port_range,
                p.source_port,
            ));
        for (list, value) in [
            (&r.network, &p.network),
            (&r.protocol, &p.protocol),
            (&r.inbound, &p.inbound),
            (&r.wifi_ssid, &p.wifi_ssid),
            (&r.wifi_bssid, &p.wifi_bssid),
        ] {
            if !list.is_empty() {
                hit = hit.and(known(value.as_ref(), |v| list.contains(v)));
            }
        }
        if !r.process_name.is_empty() {
            hit = hit.and(known(p.process_name.as_deref(), |v| {
                r.process_name
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(v))
            }));
        }
        if !r.process_path.is_empty() {
            hit = hit.and(known(p.process_path.as_deref(), |v| {
                let path = v.replace('\\', "/");
                r.process_path
                    .iter()
                    .any(|x| x.replace('\\', "/").eq_ignore_ascii_case(&path))
            }));
        }
        if !r.process_path_regex.is_empty() {
            hit = hit.and(known(p.process_path.as_deref(), |v| {
                r.process_path_regex
                    .iter()
                    .any(|pattern| regex(pattern).is_ok_and(|re| re.is_match(v)))
            }));
        }
    }
    Ok(if r.invert { hit.invert() } else { hit })
}

/// Missing probe fields propagate through AND, OR and inversion. Never claim that
/// an earlier rule is impossible merely because DNS or process lookup is pending.
pub fn explain(route: &Route, probe: &Probe) -> Result<Decision> {
    let mut route = route.clone();
    normalize(&mut route)?;
    let mut p = probe.clone();
    if let Some(name) = &mut p.domain {
        *name = domain(name)?;
    }
    for field in [
        &p.process_path,
        &p.process_name,
        &p.inbound,
        &p.network,
        &p.protocol,
        &p.wifi_ssid,
        &p.wifi_bssid,
    ]
    .into_iter()
    .flatten()
    {
        text(field, 2048)?;
    }
    if p.port == Some(0) || p.source_port == Some(0) {
        return Err(Error::InvalidRoute);
    }
    let mut conditional = Vec::new();
    for (i, r) in route.rules.iter().enumerate() {
        if matches!(
            r.action,
            Action::Resolve | Action::Sniff | Action::RouteOptions
        ) {
            continue;
        }
        match check(r, &p)? {
            No => continue,
            Unknown => conditional.push(i),
            Yes => {
                return Ok(Decision {
                    index: Some(i),
                    target: r.outbound,
                    action: r.action,
                    conditional,
                });
            }
        }
    }
    let block = route.default_outbound == Target::BLOCK;
    Ok(Decision {
        index: None,
        target: (!block).then_some(route.default_outbound),
        action: if block { Action::Reject } else { Action::Route },
        conditional,
    })
}
