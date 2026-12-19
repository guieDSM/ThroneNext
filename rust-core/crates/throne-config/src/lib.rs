//! Profile validation and deterministic engine plans.
#![forbid(unsafe_code)]

mod build;
mod dns;
mod selector;
mod validate;
mod xray;

pub use build::{Catalog, Plan, PortAllocator, compile};
pub use dns::validate_settings;
pub use selector::selector_plan;
pub use validate::{endpoint, from_value, normalize, protocol, validate_group};

use serde_json::{Map, Value};
use throne_model::{Error, Result, text};

pub(crate) type Object = Map<String, Value>;
pub(crate) const BAD: Error = Error::InvalidProfile;

fn object<'a>(v: &'a Value, keys: &str) -> Result<&'a Object> {
    let m = v.as_object().ok_or(BAD)?;
    if m.keys()
        .any(|key| !keys.split_ascii_whitespace().any(|k| k == key))
    {
        return Err(BAD);
    }
    Ok(m)
}

fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    text(v[key].as_str().ok_or(BAD)?, 4096).map_err(|_| BAD)
}

fn port(v: &Value, key: &str) -> Result<u16> {
    v[key]
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .filter(|v| *v != 0)
        .ok_or(BAD)
}

fn optional_fields(v: &Value, keys: &str, predicate: impl Fn(&Value) -> bool) -> Result<()> {
    for k in keys.split_ascii_whitespace() {
        if v.get(k).is_some_and(|x| !predicate(x)) {
            return Err(BAD);
        }
    }
    Ok(())
}

fn strings(v: &Value) -> bool {
    v.as_array().is_some_and(|a| {
        a.len() <= 256
            && a.iter()
                .all(|s| s.as_str().is_some_and(|s| text(s, 4096).is_ok()))
    })
}

fn headers(v: &Value) -> Result<()> {
    let m = v.as_object().ok_or(BAD)?;
    if m.len() > 32 {
        return Err(BAD);
    }
    let mut seen = std::collections::HashSet::new();
    for (k, v) in m {
        if k.is_empty()
            || k.len() > 64
            || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !seen.insert(k.to_ascii_lowercase())
            || matches!(
                k.to_ascii_lowercase().as_str(),
                "transfer-encoding" | "content-length" | "proxy-authorization"
            )
            || !(v.as_str().is_some_and(|s| text(s, 2048).is_ok()) || strings(v))
        {
            return Err(BAD);
        }
    }
    Ok(())
}

fn key32(v: &str) -> bool {
    throne_model::decode64(v).is_ok_and(|v| v.len() == 32)
}

/// Duration subset shared by the desktop settings and Go engine flags. Accept
/// combined units, excluding negative intervals and sub-millisecond timers.
fn duration(v: &Value) -> bool {
    let Some(mut s) = v.as_str().filter(|s| s.len() <= 32) else {
        return false;
    };
    let mut ms = 0.0;
    while !s.is_empty() {
        let Some(end) = s.find(|c: char| !c.is_ascii_digit() && c != '.') else {
            return false;
        };
        let Ok(n) = s[..end].parse::<f64>() else {
            return false;
        };
        s = &s[end..];
        let unit = if let Some(rest) = s.strip_prefix("ms") {
            s = rest;
            1.0
        } else {
            let unit = match s.as_bytes()[0] {
                b's' => 1000.0,
                b'm' => 60_000.0,
                b'h' => 3_600_000.0,
                _ => return false,
            };
            s = &s[1..];
            unit
        };
        ms += n * unit;
    }
    (1.0..=604_800_000.0).contains(&ms)
}
