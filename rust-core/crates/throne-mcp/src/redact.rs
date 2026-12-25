//! Defensive secret redaction for all MCP responses, logs, and diagnostics.
//! Raw credentials, private keys, OTP secrets, subscription tokens, and bearer
//! tokens must never cross the MCP boundary.

use serde_json::{Map, Value, json};
use throne_model::{GroupInfo, ProfileInfo, Route, Settings};

const REDACTED: &str = "[redacted]";

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "pass",
    "secret",
    "token",
    "bearer",
    "uuid",
    "private_key",
    "private",
    "preshared_key",
    "pre_shared_key",
    "auth",
    "auth_str",
    "username",
    "subscription",
    "hwid",
    "remote_url",
    "origin",
    "otp",
    "code",
    "cookie",
    "authorization",
    "api_key",
    "apikey",
    "access_key",
    "client_secret",
];

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEYS.iter().any(|&k| lower == k)
        || lower.ends_with("_password")
        || lower.ends_with("_secret")
        || lower.ends_with("_token")
        || lower.ends_with("_key")
        || lower.contains("private_key")
        || lower.contains("preshared")
}

/// Redact credential patterns inside arbitrary strings (URL userinfo, sensitive
/// query params, bearer tokens, inline key=value pairs, and PEM key blocks).
pub fn redact_string(input: &str) -> String {
    if input.contains("BEGIN PRIVATE KEY")
        || input.contains("BEGIN RSA PRIVATE KEY")
        || input.contains("BEGIN EC PRIVATE KEY")
        || input.contains("BEGIN OPENSSH PRIVATE KEY")
    {
        return REDACTED.to_string();
    }

    let mut out = input.to_string();

    // Redact `scheme://userinfo@host` -> `scheme://[redacted]@host`
    if let Some(scheme_pos) = out.find("://") {
        let rest_start = scheme_pos + 3;
        let rest = &out[rest_start..];
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            let mut sanitized = String::with_capacity(out.len());
            sanitized.push_str(&out[..rest_start]);
            sanitized.push_str(REDACTED);
            sanitized.push_str(&out[rest_start + at_pos..]);
            out = sanitized;
        }
    }

    // Redact `Bearer <token>` (case-insensitive)
    out = redact_bearer(&out);

    // Redact query/key-value secrets like `token=abc`, `password=xyz`, `key=123`
    out = redact_kv_secrets(&out);

    out
}

fn redact_bearer(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("bearer ") {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let lower_bytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if lower_bytes[i..].starts_with(b"bearer ") {
            out.push_str(&input[i..i + 7]);
            i += 7;
            while i < bytes.len() && bytes[i] == b' ' {
                out.push(' ');
                i += 1;
            }
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'"' | b'\'' | b',' | b';' | b')' | b'}')
            {
                i += 1;
            }
            out.push_str(REDACTED);
        } else {
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_kv_secrets(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let patterns = [
        "password=",
        "passwd=",
        "pass=",
        "token=",
        "secret=",
        "apikey=",
        "api_key=",
        "auth=",
        "key=",
        "uuid=",
        "private_key=",
        "preshared_key=",
    ];
    if !patterns.iter().any(|p| lower.contains(p)) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let rest_lower = &lower[i..];
        let matched = patterns.iter().find(|&&p| {
            rest_lower.starts_with(p)
                && (i == 0
                    || matches!(
                        input.as_bytes()[i - 1],
                        b'?' | b'&' | b';' | b' ' | b'\t' | b'\n' | b',' | b'"' | b'\''
                    ))
        });
        if let Some(&pat) = matched {
            out.push_str(&input[i..i + pat.len()]);
            i += pat.len();
            while i < input.len()
                && !matches!(
                    input.as_bytes()[i],
                    b'&' | b';' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b')'
                )
            {
                i += 1;
            }
            out.push_str(REDACTED);
        } else {
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Recursively sanitize an arbitrary JSON value, replacing values of sensitive
/// keys with `[redacted]` and sanitizing embedded secrets in string values.
pub fn redact_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut clean = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key(k) {
                    if v.is_null() {
                        clean.insert(k.clone(), Value::Null);
                    } else {
                        clean.insert(k.clone(), Value::String(REDACTED.into()));
                    }
                } else {
                    clean.insert(k.clone(), redact_value(v));
                }
            }
            Value::Object(clean)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_value).collect()),
        Value::String(s) => Value::String(redact_string(s)),
        other => other.clone(),
    }
}

/// Produce a safe, redacted JSON representation of core `Settings`.
pub fn redact_settings(settings: &Settings) -> Value {
    let mut val = serde_json::to_value(settings).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "mixed_auth".into(),
            if settings.mixed_auth.is_some() {
                json!({ "configured": true })
            } else {
                Value::Null
            },
        );
        if let Some(test_url) = obj.get("test_url").and_then(Value::as_str) {
            obj.insert("test_url".into(), Value::String(redact_string(test_url)));
        }
        if let Some(dns) = obj.get_mut("dns").and_then(Value::as_object_mut) {
            for field in ["direct", "remote"] {
                if let Some(s) = dns.get(field).and_then(Value::as_str) {
                    dns.insert(field.into(), Value::String(redact_string(s)));
                }
            }
        }
    }
    val
}

/// Produce a safe JSON representation of a `Route` (never exposing `remote_url`
/// tokens or `rule_set[*].origin` URLs).
pub fn redact_route(id: i64, route: &Route) -> Value {
    let mut val = serde_json::to_value(route).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("id".into(), json!(id));
        obj.insert(
            "has_remote_url".into(),
            Value::Bool(route.remote_url.is_some()),
        );
        obj.insert(
            "remote_url".into(),
            if route.remote_url.is_some() {
                Value::String(REDACTED.into())
            } else {
                Value::Null
            },
        );
        if let Some(sets) = obj.get_mut("rule_set").and_then(Value::as_array_mut) {
            for set in sets {
                if let Some(sobj) = set.as_object_mut()
                    && sobj.get("origin").is_some_and(|v| !v.is_null())
                {
                    sobj.insert("origin".into(), Value::String(REDACTED.into()));
                }
            }
        }
    }
    val
}

/// Produce a safe JSON representation of `GroupInfo`.
pub fn redact_group_info(g: &GroupInfo) -> Value {
    json!({
        "id": g.id,
        "name": redact_string(&g.name),
        "archived": g.archived,
        "subscribed": g.subscribed,
        "last_update": g.last_update,
        "count": g.count,
        "quota": g.quota,
    })
}

/// Produce a safe JSON representation of `ProfileInfo`.
pub fn redact_profile_info(p: &ProfileInfo) -> Value {
    json!({
        "id": p.id,
        "group_id": p.group_id,
        "name": redact_string(&p.name),
        "kind": p.kind,
        "server": p.server,
        "port": p.port,
        "latency_ms": p.latency_ms,
        "latency_at": p.latency_at,
        "upload": p.upload,
        "download": p.download,
        "country": p.country,
        "exit_ip": p.exit_ip,
        "download_bps": p.download_bps,
        "upload_bps": p.upload_bps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use throne_model::{MixedAuth, Secret};

    #[test]
    fn redacts_url_credentials_bearer_and_kv_secrets() {
        assert_eq!(
            redact_string("https://alice:supersecret@sub.example.org/sub?token=abc123&fmt=clash"),
            "https://[redacted]@sub.example.org/sub?token=[redacted]&fmt=clash"
        );
        assert_eq!(
            redact_string("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret"),
            "Authorization: Bearer [redacted]"
        );
        assert_eq!(
            redact_string("-----BEGIN PRIVATE KEY-----\nMIIEvAIBADAN\n-----END PRIVATE KEY-----"),
            "[redacted]"
        );
    }

    #[test]
    fn redacts_settings_mixed_auth_and_nested_values() {
        let s = Settings {
            mixed_auth: Some(MixedAuth {
                username: Secret("admin-user".into()),
                password: Secret("top-secret-pw".into()),
            }),
            ..Settings::default()
        };
        let redacted = redact_settings(&s);
        let dumped = serde_json::to_string(&redacted).unwrap();
        assert!(!dumped.contains("admin-user"));
        assert!(!dumped.contains("top-secret-pw"));
        assert_eq!(redacted["mixed_auth"]["configured"], json!(true));

        let nested = json!({
            "name": "node",
            "password": "p1",
            "nested": {
                "uuid": "11111111-1111-4111-8111-111111111111",
                "private_key": "wg-priv",
                "preshared_key": "wg-psk",
                "safe": "visible"
            }
        });
        let clean = redact_value(&nested);
        let clean_str = serde_json::to_string(&clean).unwrap();
        for secret in [
            "p1",
            "11111111-1111-4111-8111-111111111111",
            "wg-priv",
            "wg-psk",
        ] {
            assert!(!clean_str.contains(secret), "secret leaked: {secret}");
        }
        assert_eq!(clean["nested"]["safe"], json!("visible"));
    }
}
