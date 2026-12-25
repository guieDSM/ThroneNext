use crate::Catalog;
use serde_json::{Value, json};
use throne_model::*;

/// Preview and compilation share one ranking function and one clock reading.
/// An expired failure must not permanently exclude an otherwise eligible node.
pub fn selector_plan(db: &dyn Catalog, id: Id) -> Result<SelectorPlan> {
    let (_, mut profile) = db.profile(id)?;
    crate::normalize(&mut profile)?;
    if profile.kind != Protocol::Autoselector {
        return Err(Error::InvalidProfile);
    }
    let selector: Selector =
        serde_json::from_value(profile.settings).map_err(|_| Error::InvalidProfile)?;
    rank(db, &selector, &db.group(selector.gid)?, now())
}

pub(super) fn rank(db: &dyn Catalog, s: &Selector, g: &Group, at: i64) -> Result<SelectorPlan> {
    let filter = if s.name_filter.is_empty() {
        None
    } else {
        Some(throne_routing::regex(&format!("(?i:{})", s.name_filter))?)
    };
    let countries: Vec<_> = s
        .country_filter
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let mut rows = Vec::new();
    let mut plan = SelectorPlan::default();
    for m in db.members(s.gid)? {
        let age = at
            .checked_sub(m.latency_at)
            .and_then(|n| u32::try_from(n).ok());
        let fresh = m.latency_ms.filter(|&ms| {
            ms != 0
                && m.latency_at > 0
                && s.result_validity_mins > 0
                && age.is_some_and(|n| n <= s.result_validity_mins.saturating_mul(60))
        });
        let skipped = if matches!(
            m.kind,
            Protocol::Autoselector
                | Protocol::Chain
                | Protocol::Direct
                | Protocol::Tailscale
                | Protocol::SingConfig
        ) || m.kind == Protocol::XrayConfig && g.front.is_some()
        {
            Some(SkipReason::Unsupported)
        } else if [g.front, g.landing].contains(&Some(m.id)) {
            Some(SkipReason::ChainMember)
        } else if filter.as_ref().is_some_and(|f| !f.is_match(&m.name)) {
            Some(SkipReason::Name)
        } else if !countries.is_empty()
            && !m
                .country
                .as_ref()
                .is_some_and(|c| countries.iter().any(|v| v.eq_ignore_ascii_case(c)))
        {
            Some(SkipReason::Country)
        } else if s.exclude_unavailable && fresh.is_some_and(|n| n < 0) {
            Some(SkipReason::Unavailable)
        } else {
            None
        };
        if let Some(reason) = skipped {
            plan.rejected.push(RejectedMember { id: m.id, reason });
            continue;
        }
        let rank = match fresh {
            Some(ms) if ms > 0 => (0, ms),
            None => (1, 0),
            _ => (2, 0),
        };
        rows.push((s.pinned_id != Some(m.id), rank, m.id, fresh, age));
    }
    rows.sort_unstable();
    for (_, _, id, ms, age) in rows {
        if plan.pool.len() >= s.pool_cap {
            plan.rejected.push(RejectedMember {
                id,
                reason: SkipReason::PoolLimit,
            });
            continue;
        }
        plan.pool.push(id);
        if plan.built.len() < s.build_limit {
            plan.built.push(id);
        }
        if let (Some(delay_ms), Some(age_sec)) = (ms, age) {
            plan.fresh.push(MemberLatency {
                id,
                delay_ms,
                age_sec,
            });
        }
    }
    Ok(plan)
}

pub(super) fn automatic(
    s: &Selector,
    settings: &Settings,
    plan: &SelectorPlan,
    tags: &[String],
) -> Value {
    let url = if s.test_url.is_empty() {
        &settings.test_url
    } else {
        &s.test_url
    };
    let mut v = json!({"type":"urltest","tag":"automatic","outbounds":tags,"url":url,
        "interval":format!("{}s",s.interval_sec),"tolerance":s.tolerance_ms,
        "interrupt_exist_connections":s.interrupt_on_switch});
    if s.mode == SelectorMode::Urltest {
        v["idle_timeout"] = json!(format!("{}s", s.interval_sec.max(1800)));
        return v;
    }
    v["type"] = json!("auto-selector");
    if !s.connectivity_url.is_empty() {
        v["connectivity_url"] = json!(s.connectivity_url);
    }
    v["bench_interval"] = json!(format!("{}s", s.bench_interval_sec));
    v["watch_interval"] = json!(format!("{}s", s.watch_interval_sec));
    v["balance_interval"] = json!(format!("{}s", s.balance_interval_sec));
    v["timeout"] = json!(format!("{}ms", settings.test_timeout_ms));
    v["concurrency"] = json!(settings.test_concurrency);
    v["active_size"] = json!(s.active_size);
    v["sampling"] = json!(s.sampling);
    v["expected"] = json!(s.expected);
    v["dial_retries"] = json!(s.dial_retries);
    v["balance"] = json!(s.balance);
    v["balance_mode"] = json!(s.balance_mode);
    if s.max_rtt_ms != 0 {
        v["max_rtt"] = json!(format!("{}ms", s.max_rtt_ms));
    }
    // Both lists use ranking order. Only include measurements for built tags.
    let selected: std::collections::HashSet<_> = plan.built.iter().copied().collect();
    let warm:Vec<_>=plan.fresh.iter().filter(|m|selected.contains(&m.id)).map(|m| {
        json!({"tag":format!("member-{}",m.id),"rtt":m.delay_ms.clamp(0,65535),"age":m.age_sec})
    }).collect();
    if !warm.is_empty() {
        v["warm"] = Value::Array(warm);
    }
    v
}
