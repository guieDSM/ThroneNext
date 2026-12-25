use super::*;

pub(super) fn group(row: &Value, gid: Id) -> Group {
    let url = string(row, "url");
    let name = string(row, "name");
    Group {
        name: if name.trim().is_empty() {
            format!("Group {gid}")
        } else {
            name.into()
        },
        archived: yes(row, "archive"),
        subscription: (!url.is_empty()).then(|| Secret(url.into())),
        skip_auto_update: yes(row, "skip_auto_update"),
        auto_clear_unavailable: yes(row, "auto_clear_unavailable"),
        ..Group::default()
    }
}

pub(super) fn profile(
    row: &Value,
    simple: &HashSet<Id>,
    groups: &HashSet<Id>,
    chain: bool,
) -> Result<Profile> {
    let mut data = strict_json(string(row, "outbound_json").as_bytes(), MAX_PROFILE)?;
    if data["type"] == "autoselector" {
        let m = data.as_object_mut().ok_or(BAD)?;
        m.retain(|k, _| {
            matches!(
                k.as_str(),
                "type"
                    | "name"
                    | "gid"
                    | "name_filter"
                    | "country_filter"
                    | "exclude_unavailable"
                    | "pool_cap"
                    | "build_limit"
                    | "interval_sec"
                    | "tolerance_ms"
                    | "test_url"
                    | "pinned_id"
                    | "result_validity_mins"
                    | "interrupt_on_switch"
                    | "connectivity_url"
                    | "bench_interval_sec"
                    | "watch_interval_sec"
                    | "active_size"
                    | "sampling"
                    | "max_rtt_ms"
                    | "expected"
                    | "dial_retries"
                    | "balance"
                    | "balance_mode"
                    | "balance_interval_sec"
            )
        });
        if m.get("test_url") == Some(&json!("")) {
            m.remove("test_url");
        }
        m.insert("mode".into(), json!("throne"));
        if m.get("pinned_id") == Some(&json!(-1)) {
            m.remove("pinned_id");
        }
        if !groups.contains(&number(&data, "gid")?) {
            return Err(BAD);
        }
    }
    if let Some(opts) = data.as_object_mut() {
        if let Some(v) = opts.remove("uot")
            && opts.insert("udp_over_tcp".into(), v).is_some()
        {
            return Err(BAD);
        }
        if let Some(uot) = opts.get_mut("udp_over_tcp")
            && let Some(obj) = uot.as_object()
            && obj.len() == 1
            && let Some(enabled) = obj.get("enabled").and_then(Value::as_bool)
        {
            *uot = Value::Bool(enabled);
        }
        if opts.get("type").and_then(Value::as_str) == Some("socks")
            && let Some(ver) = opts.get("version").and_then(Value::as_i64)
            && matches!(ver, 4 | 5)
        {
            opts.insert("version".into(), Value::String(ver.to_string()));
        }
        if opts.get("type").and_then(Value::as_str) == Some("ssh")
            && let Some(lines) = opts
                .get("private_key")
                .and_then(Value::as_str)
                .map(|s| {
                    s.lines()
                        .map(|line| line.trim_end_matches('\r'))
                        .filter(|line| !line.is_empty())
                        .map(|line| Value::String(line.to_owned()))
                        .collect::<Vec<_>>()
                })
                .filter(|lines| !lines.is_empty())
        {
            opts.insert("private_key".into(), Value::Array(lines));
        }
        if opts.get("protocol").is_some()
            && let Some(tls) = opts
                .get_mut("streamSettings")
                .and_then(Value::as_object_mut)
                .and_then(|s| s.get_mut("tlsSettings"))
                .and_then(Value::as_object_mut)
        {
            if tls.get("serverName").and_then(Value::as_str) == Some("") {
                tls.remove("serverName");
            }
            if !tls.contains_key("pinnedPeerCertificateChainSha256")
                && let Some(pin) = tls.remove("pinnedPeerCertSha256")
            {
                let pin_str = pin.as_str().ok_or(BAD)?;
                if !pin_str.is_empty() {
                    tls.insert(
                        "pinnedPeerCertificateChainSha256".into(),
                        Value::Array(vec![Value::String(pin_str.to_owned())]),
                    );
                }
            }
        }
    }
    let mut profile = throne_config::from_value(data)?;
    let name = string(row, "name");
    if !name.trim().is_empty() {
        profile.name = text(name, 256)?.into();
    }
    if (profile.kind == Protocol::Chain) != chain {
        return Err(BAD);
    }
    if chain {
        for hop in profile.settings["list"].as_array().ok_or(BAD)? {
            if !simple.contains(&hop.as_i64().ok_or(BAD)?) {
                return Err(BAD);
            }
        }
    }
    Ok(profile)
}

pub(super) fn selector_history(value: &Value) -> Option<Vec<SelectorUsage>> {
    let items = value.as_array()?;
    let int_ts = |v: &Value| -> Option<i64> {
        v.as_i64().or_else(|| {
            v.as_f64()
                .filter(|f| f.is_finite() && f.fract() == 0.0 && *f >= 0.0 && *f <= i64::MAX as f64)
                .map(|f| f as i64)
        })
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let obj = item.as_object()?;
        out.push(SelectorUsage {
            id: obj.get("id")?.as_i64()?,
            first: int_ts(obj.get("first")?)?,
            last: int_ts(obj.get("last")?)?,
            builds: obj.get("builds")?.as_u64()?.try_into().ok()?,
            fails: obj.get("fails")?.as_u64()?.try_into().ok()?,
            name: obj
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        });
    }
    Some(out)
}

pub(super) fn speed(s: &str) -> Option<i64> {
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let value = s[..split].parse::<f64>().ok()?;
    let scale = match s[split..].trim() {
        "" | "B/s" => 1,
        "KB/s" | "KiB/s" => 1024,
        "MB/s" | "MiB/s" => 1024 * 1024,
        "GB/s" | "GiB/s" => 1024 * 1024 * 1024,
        _ => return None,
    };
    let bps = value * f64::from(scale);
    (0.0..=1e15).contains(&bps).then_some(bps as i64)
}

fn rule(row: &Value) -> Result<Option<Rule>> {
    let raw_action = row
        .get("action")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("route");
    let outbound_id = row.get("outbound_id").and_then(Value::as_i64);
    let effective_action = if raw_action == "route" {
        match outbound_id {
            Some(-3) => "reject",
            Some(-4) => "hijack-dns",
            _ => "route",
        }
    } else {
        raw_action
    };
    let mut fields = Map::new();
    for (k, v) in row.as_object().ok_or(BAD)? {
        if matches!(k.as_str(), "route_profile_id" | "rule_order") || v.is_null() || v == "" {
            continue;
        }
        if matches!(k.as_str(), "override_port" | "ip_version")
            && v.as_str()
                .is_some_and(|s| s.trim().is_empty() || s.trim() == "0")
        {
            continue;
        }
        if (matches!(k.as_str(), "reject_method" | "no_drop") && effective_action != "reject")
            || (matches!(k.as_str(), "sniffers_json" | "sniff_override_dest")
                && effective_action != "sniff")
            || (k == "strategy" && effective_action != "resolve")
            || (matches!(k.as_str(), "override_address" | "override_port")
                && !matches!(effective_action, "route" | "route-options" | "bypass"))
        {
            continue;
        }
        let (key, value) = if let Some(name) = k.strip_suffix("_json") {
            let mut parsed = strict_json(v.as_str().ok_or(BAD)?.as_bytes(), MAX_DOCUMENT)?;
            if let Some(arr) = parsed.as_array_mut() {
                arr.retain(|item| !item.as_str().is_some_and(|s| s.trim().is_empty()));
            }
            (name, parsed)
        } else if matches!(
            k.as_str(),
            "invert" | "no_drop" | "ip_is_private" | "source_ip_is_private" | "sniff_override_dest"
        ) {
            if v != 0 && v != 1 {
                return Err(BAD);
            }
            (
                if k == "sniff_override_dest" {
                    "override_destination"
                } else {
                    k.as_str()
                },
                json!(v == 1),
            )
        } else {
            (k.as_str(), v.clone())
        };
        fields.insert(key.to_string(), value);
    }
    let rule = routing::legacy_rule(Value::Object(fields))?;
    // The old editor persists one empty placeholder for each simple list.
    // Emitting one as an unconditional outbound would change every route.
    if rule.kind.starts_with("simple_")
        && rule.domain.is_empty()
        && rule.domain_suffix.is_empty()
        && rule.domain_keyword.is_empty()
        && rule.domain_regex.is_empty()
        && rule.ip_cidr.is_empty()
        && rule.process_name.is_empty()
        && rule.process_path.is_empty()
        && rule.process_path_regex.is_empty()
        && rule.rule_set.is_empty()
        && !rule.ip_is_private
    {
        return Ok(None);
    }
    Ok(Some(rule))
}

pub(super) fn route(row: &Value, rules: &[Value]) -> Result<Route> {
    let mut r = if yes(row, "is_raw") {
        let mut raw = routing::from_share(string(row, "raw_route"))?;
        if !raw.raw {
            return Err(BAD);
        }
        raw.prevent_modifications = yes(row, "prevent_modifications");
        raw
    } else {
        let mut list = Vec::new();
        for v in rules {
            if let Some(rule) = rule(v)? {
                list.push(rule);
            }
        }
        let mut r = Route {
            rules: list,
            default_outbound: Target::from_legacy(number(row, "default_outbound_id")?)?,
            ..Route::default()
        };
        if yes(row, "is_remote") {
            r.remote_url = Some(Secret(string(row, "remote_url").into()));
            r.auto_update = yes(row, "auto_update");
        }
        r
    };
    r.name = string(row, "name").to_string();
    if r.name.trim().is_empty() {
        r.name = format!("Route {}", id(row, "id")?);
    }
    routing::legacy_assets(&mut r)?;
    routing::normalize(&mut r)?;
    Ok(r)
}

pub(super) fn otp(row: &Value) -> Result<Otp> {
    Ok(Otp {
        name: string(row, "name").into(),
        issuer: string(row, "issuer").into(),
        secret: Secret(string(row, "secret").into()),
        kind: match number(row, "type")? {
            0 => OtpKind::Totp,
            1 => OtpKind::Hotp,
            _ => return Err(BAD),
        },
        algorithm: match number(row, "algorithm")? {
            0 => OtpAlgorithm::Sha1,
            1 => OtpAlgorithm::Sha256,
            2 => OtpAlgorithm::Sha512,
            _ => return Err(BAD),
        },
        digits: number(row, "digits")?.try_into().map_err(|_| BAD)?,
        period: number(row, "period")?.try_into().map_err(|_| BAD)?,
        counter: number(row, "counter")?.try_into().map_err(|_| BAD)?,
    })
}

fn boolean(v: &str) -> Result<bool> {
    match v {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(BAD),
    }
}

fn take_flag(values: &mut Map<String, Value>, key: &str) -> Result<bool> {
    values
        .remove(key)
        .map_or(Ok(false), |v| boolean(v.as_str().ok_or(BAD)?))
}

fn take_string(values: &mut Map<String, Value>, key: &str, default: &str) -> Result<String> {
    match values.remove(key) {
        Some(Value::String(s)) => Ok(s),
        None => Ok(default.into()),
        _ => Err(BAD),
    }
}

/// A legacy WARP account is already provisioned. Import it as a regular
/// userspace WireGuard endpoint without contacting an enrollment service.
pub(super) fn warp(values: &mut Map<String, Value>) -> Result<Option<(Profile, bool)>> {
    let enabled = take_flag(values, "enable_warp")?;
    let field = |k: &str| values.get(k).and_then(Value::as_str).unwrap_or_default();
    let parse = || -> Result<Profile> {
        let ep = text(field("warp_ep"), 320)?;
        let (address, port) = if let Ok(socket) = ep.parse::<std::net::SocketAddr>() {
            (host(&socket.ip().to_string())?, socket.port())
        } else if ep.parse::<std::net::Ipv6Addr>().is_ok() || ep.ends_with(']') {
            (host(ep)?, 2408)
        } else if let Some((name, port)) = ep.rsplit_once(':') {
            (host(name)?, port.parse::<u16>().map_err(|_| BAD)?)
        } else {
            (host(ep)?, 2408)
        };
        let raw_addrs = strict_json(field("warp_ifc_addrs").as_bytes(), 4096)?;
        let addresses: Vec<String> = raw_addrs
            .as_array()
            .ok_or(BAD)?
            .iter()
            .map(|v| {
                let s = v.as_str().ok_or(BAD)?.trim();
                if s.contains('/') {
                    Ok(s.to_owned())
                } else if let Ok(ip) = s.parse::<std::net::IpAddr>() {
                    Ok(if ip.is_ipv6() {
                        format!("{ip}/128")
                    } else {
                        format!("{ip}/32")
                    })
                } else {
                    Err(BAD)
                }
            })
            .collect::<Result<_>>()?;
        let mut peer = json!({
            "address": address, "port": port, "public_key": field("warp_public_key"),
            "allowed_ips": ["0.0.0.0/0", "::/0"], "persistent_keepalive_interval": 10
        });
        let reserved = field("warp_reserved");
        if !reserved.is_empty() {
            let list = strict_json(reserved.as_bytes(), 128)?;
            let list = list.as_array().ok_or(BAD)?;
            if !list.is_empty() {
                let octets = list
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(|s| s.parse::<u8>().map_err(|_| BAD))
                            .or_else(|| v.as_u64().map(|n| u8::try_from(n).map_err(|_| BAD)))
                            .ok_or(BAD)?
                    })
                    .collect::<Result<Vec<_>>>()?;
                peer["reserved"] = json!(octets);
            }
        }
        throne_config::from_value(json!({
            "type": "wireguard", "tag": "WARP", "private_key": field("warp_private_key"),
            "address": addresses, "mtu": 1280, "peers": [peer]
        }))
    };
    let profile = match parse() {
        Ok(p) => p,
        // Disabled, incomplete accounts remain in the encrypted archive.
        Err(_) if !enabled => return Ok(None),
        Err(_) => return Err(BAD),
    };
    for key in [
        "warp_private_key",
        "warp_public_key",
        "warp_ep",
        "warp_ifc_addrs",
        "warp_reserved",
    ] {
        values.remove(key);
    }
    Ok(Some((profile, enabled)))
}

fn network_services(values: &mut Map<String, Value>, s: &mut Settings) -> Result<()> {
    let dns = &mut s.dns;
    let strategy = match dns.final_server {
        DnsFinal::Direct => "direct_dns_strategy",
        DnsFinal::Remote => "remote_dns_strategy",
    };
    if let Some(v) = values.get(strategy) {
        if v == "" {
            dns.strategy = DnsStrategy::Auto;
            values.remove(strategy);
        } else if let Ok(strategy_value) = serde_json::from_value(v.clone()) {
            dns.strategy = strategy_value;
            values.remove(strategy);
        }
    }
    if take_flag(values, "dns_disable_cache")? {
        dns.cache_capacity = 0;
    }
    if take_flag(values, "enable_dns_server")? {
        dns.listen_port = Some(
            take_string(values, "dns_server_listen_port", "53")?
                .parse()
                .map_err(|_| BAD)?,
        );
        let input = take_string(values, "dns_server_rules", "[]")?;
        let selectors: Vec<String> =
            serde_json::from_value(strict_json(input.as_bytes(), MAX_DOCUMENT)?)
                .map_err(|_| BAD)?;
        if selectors
            .iter()
            .any(|s| !s.trim().is_empty() && !s.trim_start().starts_with('#'))
        {
            let ipv4 = take_string(values, "dns_v4_resp", "127.0.0.1")?;
            let ipv6 = take_string(values, "dns_v6_resp", "::1")?;
            dns.answers.push(DnsAnswer {
                selectors,
                ipv4: (!ipv4.is_empty())
                    .then(|| ipv4.parse())
                    .transpose()
                    .map_err(|_| BAD)?,
                ipv6: (!ipv6.is_empty())
                    .then(|| ipv6.parse())
                    .transpose()
                    .map_err(|_| BAD)?,
            });
        }
    }
    if take_flag(values, "enable_ntp")? {
        let interval = take_string(values, "ntp_interval", "")?;
        let interval_secs = if interval.is_empty() {
            1800
        } else {
            let scale = match interval.as_bytes().last() {
                Some(b's') => 1,
                Some(b'm') => 60,
                Some(b'h') => 3600,
                _ => return Err(BAD),
            };
            interval[..interval.len() - 1]
                .parse::<u32>()
                .ok()
                .and_then(|v| v.checked_mul(scale))
                .ok_or(BAD)?
        };
        let port = take_string(values, "ntp_server_port", "123")?
            .parse()
            .map_err(|_| BAD)?;
        s.ntp = Some(Ntp {
            server: take_string(values, "ntp_server_address", "")?,
            port: if port == 0 { 123 } else { port },
            via_proxy: match take_string(values, "ntp_outbound", "direct")?.as_str() {
                "direct" => false,
                "proxy" => true,
                _ => return Err(BAD),
            },
            interval_secs,
        });
    }
    Ok(())
}

fn fragments(values: &mut Map<String, Value>, s: &mut Settings) -> Result<()> {
    let range = |input: &str, default: [u16; 2]| -> Result<[u16; 2]> {
        if input.is_empty() {
            return Ok(default);
        }
        let (lo, hi) = input.split_once('-').unwrap_or((input, input));
        Ok([lo.parse().map_err(|_| BAD)?, hi.parse().map_err(|_| BAD)?])
    };
    match take_string(values, "fragment_implementation", "built-in")?.as_str() {
        "custom" => {
            s.tls.custom_fragment = Some(CustomFragment {
                size_bytes: range(&take_string(values, "fragment_size", "")?, [10, 100])?,
                sleep_ms: range(&take_string(values, "fragment_sleep", "")?, [2, 5])?,
            });
        }
        "built-in" | "" => (),
        _ => return Err(BAD),
    }
    Ok(())
}

fn resolver(value: &str) -> String {
    // Match DnsAddressPolicy.hpp for older databases that stored an IP as DoT SNI.
    if let Ok(mut url) = url::Url::parse(value)
        && url.scheme() == "tls"
        && matches!(url.host_str(), Some("77.88.8.8" | "77.88.8.1"))
        && url.set_host(Some("common.dot.dns.yandex.net")).is_ok()
    {
        return url.into();
    }
    value.to_owned()
}

pub(super) fn settings(values: &mut Map<String, Value>) -> Result<Settings> {
    // An absent, malformed or disabled schedule must never enable downloads.
    let mut s = Settings {
        refresh_minutes: 0,
        ..Settings::default()
    };
    s.mixed_enabled = !take_flag(values, "disable_mixed_inbound")?;
    values.retain(|key, value| {
        let mut next = s.clone();
        if setting(&mut next, key, value.as_str().unwrap_or_default()).is_ok()
            && throne_config::validate_settings(&next).is_ok()
        {
            s = next;
            false
        } else {
            true
        }
    });
    if take_flag(values, "random_inbound_port")? {
        s.mixed_port = 0;
    }
    if take_flag(values, "inbound_auth")? {
        let mut credential = |name: &str| match values.remove(name) {
            Some(Value::String(s)) => Ok(Secret(s)),
            _ => Err(BAD),
        };
        s.mixed_auth = Some(MixedAuth {
            username: credential("inbound_user")?,
            password: credential("inbound_pass")?,
        });
    }
    if take_flag(values, "vpn_ipv6")? {
        s.tun.ipv6 = Some(match values.remove("vpn_tun_ipv6_cidr") {
            Some(Value::String(s)) => s,
            None => "fdfe:dcba:9876::1/96".into(),
            _ => return Err(BAD),
        });
    }
    network_services(values, &mut s)?;
    fragments(values, &mut s)?;
    throne_config::validate_settings(&s)?;
    Ok(s)
}

fn setting(s: &mut Settings, k: &str, v: &str) -> Result<()> {
    let flag = || boolean(v);
    let minutes = || {
        v.parse::<i32>()
            .map(|n| if n < 30 { 0 } else { n as u32 })
            .map_err(|_| BAD)
    };
    match k {
        "inbound_socks_port" => s.mixed_port = v.parse().map_err(|_| BAD)?,
        "test_concurrent" => s.test_concurrency = v.parse().map_err(|_| BAD)?,
        "traffic_stats_retention_days" => s.retention_days = v.parse().map_err(|_| BAD)?,
        "sub_auto_update" => s.refresh_minutes = minutes()?,
        "route_auto_update" => s.route_refresh_minutes = minutes()?,
        "url_test_timeout_ms" => s.test_timeout_ms = v.parse().map_err(|_| BAD)?,
        "test_url" => s.test_url = v.into(),
        "disable_traffic_stats" => s.stats = !flag()?,
        "vpn_mtu" => s.tun.mtu = v.parse().map_err(|_| BAD)?,
        "vpn_tun_ipv4_cidr" => s.tun.ipv4 = v.into(),
        "vpn_impl" => s.tun.stack = serde_json::from_value(json!(v)).map_err(|_| BAD)?,
        "vpn_strict_route" => s.tun.strict = flag()?,
        "vpn_auto_redirect" if cfg!(target_os = "linux") => s.tun.auto_redirect = flag()?,
        "enable_tun_routing" => s.tun.bypass_direct = flag()?,
        "disable_private_range_bypass" => s.tun.bypass_private = !flag()?,
        "fakedns" => s.dns.fake_ip = flag()?,
        "dns_reverse_mapping" => s.dns.reverse_mapping = flag()?,
        "dns_cache_capacity" => s.dns.cache_capacity = v.parse().map_err(|_| BAD)?,
        "direct_dns" => s.dns.direct = resolver(v),
        "remote_dns" => s.dns.remote = resolver(v),
        "dns_final_out" => {
            s.dns.final_server = serde_json::from_value(json!(v)).map_err(|_| BAD)?
        }
        "dns_disable_expire" => s.dns.disable_expire = flag()?,
        "enable_dns_routing" => s.dns.route_rules = flag()?,
        "adblock_enable" => s.adblock = flag()?.then(|| "throne-adblocksingbox.srs".into()),
        "tls_tricks_default_on" => s.tls.mixedcase_sni = flag()?,
        "fragment_default_on" => s.tls.fragment = flag()?,
        "utlsFingerprint" => s.tls.fingerprint = (!v.is_empty()).then(|| v.into()),
        "use_mozilla_certs" => s.mozilla_certs = flag()?,
        _ => return Err(Error::Unsupported),
    }
    Ok(())
}
