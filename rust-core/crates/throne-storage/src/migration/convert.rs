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
    if let Some(opts) = data.as_object_mut()
        && let Some(v) = opts.remove("uot")
        && opts.insert("udp_over_tcp".into(), v).is_some()
    {
        return Err(BAD);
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
    (0.0..1e12)
        .contains(&value)
        .then_some((value * f64::from(scale)) as i64)
}

fn rule(row: &Value) -> Result<Option<Rule>> {
    let mut fields = Map::new();
    for (k, v) in row.as_object().ok_or(BAD)? {
        if matches!(k.as_str(), "route_profile_id" | "rule_order") || v.is_null() || v == "" {
            continue;
        }
        let (key, value) = if let Some(name) = k.strip_suffix("_json") {
            (
                name,
                strict_json(v.as_str().ok_or(BAD)?.as_bytes(), MAX_DOCUMENT)?,
            )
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
        "direct_dns" => s.dns.direct = v.into(),
        "remote_dns" => s.dns.remote = v.into(),
        "remote_dns_strategy" => {
            s.dns.strategy = serde_json::from_value(json!(v)).map_err(|_| BAD)?
        }
        _ => return Err(Error::Unsupported),
    }
    Ok(())
}
