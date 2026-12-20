//! Route policy, matching, import and compilation.
#![forbid(unsafe_code)]

mod compile;
mod matcher;
mod share;
mod simple;

pub use compile::{answer_rules, compile, dns_rules, tun_exclusions};
pub use matcher::explain;
pub use share::{
    from_share, from_share_named, legacy_assets, legacy_rule, to_share, to_share_named,
};
pub use simple::{apply_exceptions, parse_line, validate_capture};

use regex::{Regex, RegexBuilder};
use std::collections::HashSet;
use throne_model::*;

const MAX_PATTERNS: usize = 128;
const MAX_ITEMS: usize = 32_768;
const MAX_REGEX_SIZE: usize = 128 * 1024;

pub fn regex(pattern: &str) -> Result<Regex> {
    text(pattern, 512)?;
    RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_SIZE)
        .dfa_size_limit(MAX_REGEX_SIZE)
        .nest_limit(32)
        .build()
        .map_err(|_| Error::InvalidRoute)
}

pub fn asset_name(name: &str) -> Result<()> {
    let stem = name.strip_suffix(".srs").ok_or(Error::InvalidRoute)?;
    if !token(stem)
        || stem.contains('.')
        || (stem.to_ascii_lowercase().starts_with("managed-") && RuleSet::digest(name).is_none())
        || matches!(
            stem.to_ascii_uppercase().as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CLOCK$"
        )
        || (stem.len() == 4
            && ["COM", "LPT"].contains(&&stem[..3].to_ascii_uppercase()[..])
            && stem.as_bytes()[3].is_ascii_digit())
    {
        return Err(Error::InvalidRoute);
    }
    Ok(())
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub(crate) fn ports(range: &str) -> Result<(u16, u16)> {
    let (left, right) = range.split_once(':').ok_or(Error::InvalidRoute)?;
    if left.is_empty() && right.is_empty() {
        return Err(Error::InvalidRoute);
    }
    let lo = if left.is_empty() {
        1
    } else {
        left.parse().map_err(|_| Error::InvalidRoute)?
    };
    let hi = if right.is_empty() {
        u16::MAX
    } else {
        right.parse().map_err(|_| Error::InvalidRoute)?
    };
    if lo == 0 || lo > hi {
        return Err(Error::InvalidRoute);
    }
    Ok((lo, hi))
}

fn valid_target(t: Target) -> bool {
    !matches!(t,Target::Profile(id) if id<0)
}

pub fn normalize(route: &mut Route) -> Result<()> {
    text(&route.name, 256)?;
    if !valid_target(route.default_outbound)
        || route.rules.len() > MAX_RULES
        || route.rule_set.len() > 256
        || (route.auto_update && route.remote_url.is_none())
        || (route.raw && route.remote_url.is_some())
        || (route.prevent_modifications && !route.raw)
    {
        return Err(Error::InvalidRoute);
    }
    if let Some(url) = &route.remote_url {
        remote_url(&url.0)?;
    }
    let mut tags = HashSet::new();
    for set in &route.rule_set {
        if let Some(origin) = &set.origin {
            remote_url(&origin.0)?;
        }
        if set.origin.is_none() || !set.file.is_empty() {
            asset_name(&set.file)?;
        }
        if !token(&set.tag) || !tags.insert(set.tag.as_str()) {
            return Err(Error::InvalidRoute);
        }
    }
    let mut budget = Budget::default();
    for r in &mut route.rules {
        budget.check(r, 0, &tags)?;
    }
    if route.find_process == Some(false) && uses_process(&route.rules) {
        return Err(Error::InvalidRoute);
    }
    Ok(())
}

pub fn uses_process(rules: &[Rule]) -> bool {
    rules.iter().any(|r| {
        !r.process_name.is_empty()
            || !r.process_path.is_empty()
            || !r.process_path_regex.is_empty()
            || uses_process(&r.rules)
    })
}

#[derive(Default)]
struct Budget {
    rules: usize,
    items: usize,
    patterns: usize,
}
impl Budget {
    fn check(&mut self, r: &mut Rule, depth: usize, tags: &HashSet<&str>) -> Result<()> {
        self.rules += 1;
        self.patterns += r.domain_regex.len() + r.process_path_regex.len();
        let strings = [
            &r.network,
            &r.protocol,
            &r.inbound,
            &r.domain,
            &r.domain_suffix,
            &r.domain_keyword,
            &r.domain_regex,
            &r.process_name,
            &r.process_path,
            &r.process_path_regex,
            &r.wifi_ssid,
            &r.wifi_bssid,
            &r.rule_set,
            &r.sniffer,
            &r.port_range,
            &r.source_port_range,
        ];
        let item_count = strings.iter().map(|x| x.len()).sum::<usize>()
            + r.port.len()
            + r.source_port.len()
            + r.ip_cidr.len()
            + r.source_ip_cidr.len();
        self.items += item_count;
        if depth > 8
            || self.rules > MAX_RULES
            || self.patterns > MAX_PATTERNS
            || self.items > MAX_ITEMS
        {
            return Err(Error::LimitExceeded);
        }
        if !r.name.is_empty() {
            text(&r.name, 256)?;
        }
        if !r.kind.is_empty() && !token(&r.kind) {
            return Err(Error::InvalidRoute);
        }
        if r.mode.is_some() != !r.rules.is_empty()
            || (r.mode.is_some()
                && (item_count > 0
                    || r.ip_version.is_some()
                    || r.source_ip_is_private
                    || r.ip_is_private))
            || (r.kind == "logical") != r.mode.is_some()
        {
            return Err(Error::InvalidRoute);
        }
        if depth > 0 && (r.outbound.is_some() || r.action != Action::Route) {
            return Err(Error::InvalidRoute);
        }
        if depth == 0 {
            if matches!(r.action, Action::Route | Action::Bypass) != r.outbound.is_some()
                || !r.outbound.is_none_or(valid_target)
            {
                return Err(Error::InvalidRoute);
            }
            if r.outbound == Some(Target::BLOCK) {
                r.outbound = None;
                r.action = Action::Reject;
            }
        }
        if !matches!(r.ip_version, None | Some(4 | 6))
            || r.network
                .iter()
                .any(|x| !matches!(x.as_str(), "tcp" | "udp" | "icmp"))
            || r.port.contains(&0)
            || r.source_port.contains(&0)
            || r.override_port == Some(0)
            || r.rule_set.iter().any(|s| !tags.contains(s.as_str()))
            || r.reject_method
                .as_deref()
                .is_some_and(|s| !matches!(s, "default" | "drop" | "reply"))
            || r.strategy.as_deref().is_some_and(|s| {
                !matches!(s, "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only")
            })
            || ((r.no_drop || r.reject_method.is_some()) && r.action != Action::Reject)
            || ((!r.sniffer.is_empty() || r.override_destination) && r.action != Action::Sniff)
            || r.strategy.is_some() && r.action != Action::Resolve
            || (r.override_address.is_some() || r.override_port.is_some())
                && !matches!(
                    r.action,
                    Action::Route | Action::RouteOptions | Action::Bypass
                )
        {
            return Err(Error::InvalidRoute);
        }
        for item in strings.into_iter().flatten() {
            text(item, 2048)?;
        }
        for sub in &mut r.rules {
            self.check(sub, depth + 1, tags)?;
        }
        for d in &mut r.domain {
            *d = domain(d)?;
        }
        for s in &mut r.domain_suffix {
            *s = domain(s.trim_start_matches("*.").trim_start_matches('.'))?;
        }
        for cidr in r.ip_cidr.iter_mut().chain(&mut r.source_ip_cidr) {
            *cidr = cidr.trunc();
        }
        for p in r
            .process_name
            .iter()
            .chain(&r.protocol)
            .chain(&r.inbound)
            .chain(&r.sniffer)
        {
            if p.contains(['/', '\\']) {
                return Err(Error::InvalidRoute);
            }
        }
        for p in r.port_range.iter().chain(&r.source_port_range) {
            ports(p)?;
        }
        for pattern in r.domain_regex.iter().chain(&r.process_path_regex) {
            regex(pattern)?;
        }
        if let Some(addr) = &r.override_address {
            host(addr)?;
        }
        Ok(())
    }
}

pub fn references(route: &Route) -> Vec<Id> {
    let mut ids: Vec<_> = std::iter::once(route.default_outbound)
        .chain(route.rules.iter().filter_map(|r| r.outbound))
        .filter_map(|t| {
            if let Target::Profile(id) = t {
                Some(id)
            } else {
                None
            }
        })
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}
