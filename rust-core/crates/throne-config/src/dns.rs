use ipnet::IpNet;
use serde_json::{Value, json};
use std::net::IpAddr;
use throne_model::*;
use url::Url;

fn resolver(raw: &str, tag: &str, remote: bool) -> Result<Value> {
    let bad = Error::InvalidConfig;
    text(raw, 2048)?;
    if raw == "local" || raw == "localhost" {
        if remote {
            return Err(bad);
        }
        return Ok(json!({"type":"local","tag":tag}));
    }
    let raw = if let Ok(ip) = raw.parse::<IpAddr>() {
        if ip.is_ipv6() {
            format!("udp://[{ip}]")
        } else {
            format!("udp://{ip}")
        }
    } else {
        raw.into()
    };
    if raw.contains('\\') || raw.chars().any(char::is_whitespace) {
        return Err(bad);
    }
    let u = Url::parse(&raw).map_err(|_| bad)?;
    if !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || u.query().is_some()
        || u.port() == Some(0)
        || (u.scheme() != "https" && !matches!(u.path(), "" | "/"))
    {
        return Err(bad);
    }
    let default = match u.scheme() {
        "udp" | "tcp" => 53,
        "tls" | "quic" => 853,
        "https" => 443,
        _ => return Err(bad),
    };
    let name = host(u.host_str().ok_or(bad)?)?;
    let mut v = json!({"type":u.scheme(),"tag":tag,"server":name,"server_port":u.port().unwrap_or(default)});
    if name.parse::<IpAddr>().is_err() {
        v["domain_resolver"] = json!(if remote { "dns-direct" } else { "bootstrap" });
    }
    if u.scheme() == "https" && u.path() != "/" {
        v["path"] = json!(u.path());
    }
    if remote {
        v["detour"] = json!("proxy");
    }
    Ok(v)
}

pub fn validate_settings(s: &Settings) -> Result<()> {
    let bad = Error::InvalidConfig;
    if !(1..=3650).contains(&s.retention_days)
        || !(1..=16).contains(&s.test_concurrency)
        || !(250..=60000).contains(&s.test_timeout_ms)
        || [s.refresh_minutes, s.route_refresh_minutes]
            .iter()
            .any(|n| *n != 0 && !(30..=43200).contains(n))
        || s.warp.is_some_and(|id| id < 0)
        || s.dns.cache_capacity > 1_048_576
        || s.bypass.len() > 128
        || s.dns.listen_port == Some(0)
        || (s.mixed_enabled && s.dns.listen_port == Some(s.mixed_port))
    {
        return Err(bad);
    }
    remote_url(&s.test_url)?;
    if s.tls
        .fingerprint
        .as_deref()
        .is_some_and(|f| !crate::validate::fingerprint(f))
    {
        return Err(bad);
    }
    if let Some(custom) = &s.tls.custom_fragment {
        let [small, large] = custom.size_bytes;
        let [fast, slow] = custom.sleep_ms;
        if small == 0 || small > large || large > 16384 || fast > slow || slow > 1000 {
            return Err(bad);
        }
    }
    if let Some(file) = &s.adblock {
        throne_routing::asset_name(file)?;
    }
    if let Some(ntp) = &s.ntp {
        host(&ntp.server)?;
        if ntp.port == 0 || !(60..=86400).contains(&ntp.interval_secs) {
            return Err(bad);
        }
    }
    throne_routing::answer_rules(&s.dns.answers, None)?;
    if let Some(auth) = &s.mixed_auth {
        if text(&auth.username.0, 255)?.contains(':') {
            return Err(bad);
        }
        text(&auth.password.0, 255)?;
    }
    for b in &s.bypass {
        text(b, 253)?;
        if b != "<local>"
            && !b
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-*.[]:".contains(&c))
        {
            return Err(bad);
        }
    }
    resolver(&s.dns.direct, "dns-direct", false)?;
    resolver(&s.dns.remote, "dns-remote", true)?;
    let tun = &s.tun;
    let IpNet::V4(n) = tun.ipv4.parse().map_err(|_| bad)? else {
        return Err(bad);
    };
    if !n.addr().is_private()
        || !(16..=30).contains(&n.prefix_len())
        || n.addr() == n.network()
        || n.addr() == n.broadcast()
        || !(1280..=9000).contains(&tun.mtu)
    {
        return Err(bad);
    }
    if let Some(addr) = &tun.ipv6 {
        let IpNet::V6(n) = addr.parse().map_err(|_| bad)? else {
            return Err(bad);
        };
        if !n.addr().is_unique_local() || !(48..=126).contains(&n.prefix_len()) {
            return Err(bad);
        }
    }
    if !cfg!(target_os = "linux") && tun.auto_redirect {
        return Err(Error::Unsupported);
    }
    Ok(())
}

pub(super) fn build(
    s: &Settings,
    route: &Route,
    mut domains: Vec<String>,
    system_dns: bool,
    direct_proxy: bool,
) -> Result<Value> {
    let direct = resolver(&s.dns.direct, "dns-direct", false)?;
    if system_dns
        && (direct["type"] == "local"
            || direct.get("domain_resolver").is_some()
            || direct["server"]
                .as_str()
                .and_then(|ip| ip.parse::<IpAddr>().ok())
                .is_some_and(|ip| ip.is_loopback()))
    {
        return Err(Error::InvalidConfig);
    }
    let mut servers = Vec::new();
    if direct.get("domain_resolver").is_some() {
        servers.push(json!({"type":"local","tag":"bootstrap"}));
    }
    servers.push(direct);
    let mut remote = resolver(&s.dns.remote, "dns-remote", true)?;
    // sing-box rejects a detour to an empty direct outbound at runtime,
    // even after accepting it in the offline config check.
    if direct_proxy {
        remote
            .as_object_mut()
            .ok_or(Error::Internal)?
            .remove("detour");
    }
    servers.push(remote);
    let mut rules = Vec::new();
    domains.sort_unstable();
    domains.dedup();
    if !domains.is_empty() {
        rules.push(json!({"domain":domains,"server":"dns-direct"}));
    }
    rules.extend(throne_routing::answer_rules(&s.dns.answers, Some(route))?);
    let route_dns = if s.dns.route_rules {
        throne_routing::dns_rules(route)
    } else {
        Vec::new()
    };
    if s.dns.fake_ip {
        let (direct_rules, remote_rules): (Vec<_>, Vec<_>) = route_dns
            .into_iter()
            .partition(|rule| rule["server"] == "dns-direct");
        rules.extend(direct_rules);
        servers.push(json!({"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/15","inet6_range":"fc00::/18"}));
        rules.push(json!({"query_type":["A","AAAA"],"server":"fake"}));
        rules.extend(remote_rules);
    } else {
        rules.extend(route_dns);
    }
    let final_server = match s.dns.final_server {
        DnsFinal::Direct => "dns-direct",
        DnsFinal::Remote => "dns-remote",
    };
    let mut output = json!({"servers":servers,"rules":rules,"final":final_server,
        "reverse_mapping":s.dns.reverse_mapping,"disable_expire":s.dns.disable_expire});
    if s.dns.fake_ip {
        output["independent_cache"] = true.into();
    }
    if s.dns.strategy != DnsStrategy::Auto {
        output["strategy"] = json!(s.dns.strategy);
    }
    if s.dns.cache_capacity == 0 {
        output["disable_cache"] = true.into();
    } else {
        output["cache_capacity"] = s.dns.cache_capacity.into();
    }
    Ok(output)
}
