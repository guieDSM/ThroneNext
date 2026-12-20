//! Interchange for synthetic fixtures. Real migration payloads and code
//! generation stay with the live peer.
use super::*;
use serde_json::{Value, json};
use url::Url;

const BAD: Error = Error::InvalidInput;
const MAX: usize = 256;

fn link(raw: &str) -> Result<Otp> {
    if raw.starts_with("otpauth-migration://") {
        return Err(Error::Unsupported);
    }
    if !raw.contains("://") {
        return Ok(Otp {
            name: "OTP".into(),
            secret: Secret(raw.into()),
            ..Default::default()
        });
    }
    let url = Url::parse(raw).map_err(|_| BAD)?;
    if url.scheme() != "otpauth" {
        return Err(BAD);
    }
    let mut entry = Otp {
        name: percent_encoding::percent_decode_str(url.path().trim_start_matches('/'))
            .decode_utf8()
            .map_err(|_| BAD)?
            .into_owned(),
        kind: match url.host_str() {
            Some("totp") => OtpKind::Totp,
            Some("hotp") => OtpKind::Hotp,
            _ => return Err(BAD),
        },
        ..Default::default()
    };
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "secret" => entry.secret = Secret(v.into_owned()),
            "issuer" => entry.issuer = v.into_owned(),
            "period" => entry.period = v.parse().map_err(|_| BAD)?,
            "counter" => entry.counter = v.parse().map_err(|_| BAD)?,
            "digits" => entry.digits = v.parse().map_err(|_| BAD)?,
            "algorithm" => {
                entry.algorithm =
                    serde_json::from_value(json!(v.to_ascii_lowercase())).map_err(|_| BAD)?
            }
            _ => {}
        }
    }
    Ok(entry)
}

pub(super) fn parse(input: &str) -> Result<Vec<Otp>> {
    let input = input.trim();
    if input.len() > 1_048_576 {
        return Err(Error::LimitExceeded);
    }
    let entries = if input.starts_with(['{', '[']) {
        let values = match strict_json(input.as_bytes(), 1_048_576)? {
            Value::Array(a) => a,
            Value::Object(mut o) if o.get("version") == Some(&json!(1)) => {
                let Some(Value::Array(a)) = o.remove("otp") else {
                    return Err(BAD);
                };
                a
            }
            other => vec![other],
        };
        values
            .into_iter()
            .take(MAX + 1)
            .map(|mut v| {
                let fields = v.as_object_mut().ok_or(BAD)?;
                if let Some(t) = fields.remove("type") {
                    fields.insert("kind".into(), t);
                }
                for key in ["kind", "algorithm"] {
                    if let Some(Value::String(value)) = fields.get_mut(key) {
                        value.make_ascii_lowercase();
                    }
                }
                serde_json::from_value(v).map_err(|_| BAD)
            })
            .collect::<Result<Vec<_>>>()?
    } else {
        input
            .lines()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .take(MAX + 1)
            .map(link)
            .collect::<Result<Vec<_>>>()?
    };
    if !(1..=MAX).contains(&entries.len()) {
        return Err(Error::LimitExceeded);
    }
    for e in &entries {
        text(&e.name, 256)?;
        text(&e.secret.0, 1024)?;
        if e.secret.0.is_empty() || !(4..=10).contains(&e.digits) || !(1..=3600).contains(&e.period)
        {
            return Err(BAD);
        }
    }
    Ok(entries)
}

pub(super) fn export(all: &BTreeMap<Id, Otp>, ids: &[Id], format: OtpFormat) -> Result<Secret> {
    if !(1..=MAX).contains(&ids.len()) {
        return Err(Error::LimitExceeded);
    }
    let entries = ids
        .iter()
        .map(|id| all.get(id).ok_or(Error::NotFound))
        .collect::<Result<Vec<_>>>()?;
    match format {
        OtpFormat::Migration => Err(Error::Unsupported),
        OtpFormat::Json => {
            let mut rows = Vec::new();
            for entry in entries {
                let mut row = serde_json::to_value(entry).map_err(|_| BAD)?;
                let fields = row.as_object_mut().ok_or(BAD)?;
                let kind = fields.remove("kind").ok_or(BAD)?;
                fields.insert("type".into(), kind);
                rows.push(row);
            }
            Ok(Secret(json!({"version":1,"otp":rows}).to_string()))
        }
        OtpFormat::Links => {
            let mut out = Secret::default();
            for entry in entries {
                let mut url = Url::parse(match entry.kind {
                    OtpKind::Totp => "otpauth://totp/",
                    OtpKind::Hotp => "otpauth://hotp/",
                })
                .map_err(|_| BAD)?;
                url.set_path(&entry.name);
                let algorithm = match entry.algorithm {
                    OtpAlgorithm::Sha1 => "SHA1",
                    OtpAlgorithm::Sha256 => "SHA256",
                    OtpAlgorithm::Sha512 => "SHA512",
                };
                url.query_pairs_mut()
                    .append_pair("secret", &entry.secret.0)
                    .append_pair("issuer", &entry.issuer)
                    .append_pair("algorithm", algorithm)
                    .append_pair("digits", &entry.digits.to_string())
                    .append_pair("period", &entry.period.to_string())
                    .append_pair("counter", &entry.counter.to_string());
                if !out.0.is_empty() {
                    out.0.push('\n');
                }
                out.0.push_str(url.as_str());
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn export_only_selected_entries_in_requested_order() {
        let row = |name: &str| Otp {
            name: name.into(),
            secret: Secret("DEMO".into()),
            kind: OtpKind::Hotp,
            counter: 7,
            ..Default::default()
        };
        let items = BTreeMap::from([(1, row("Сеть 1")), (2, row("Skip")), (3, row("Mobile"))]);
        for fmt in [OtpFormat::Json, OtpFormat::Links] {
            let data = export(&items, &[3, 1], fmt).unwrap();
            assert_eq!(parse(&data.0).unwrap(), [row("Mobile"), row("Сеть 1")]);
        }
        assert!(parse("otpauth://totp/a?secret=AAAA\notpauth://totp/b").is_err());
    }
}
