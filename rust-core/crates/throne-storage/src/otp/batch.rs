//! Interchange with the Qt client's JSON and Google Authenticator migration
//! payloads. Decode the two known protobuf messages without a recursive parser.
use super::{export_otp, key, parse_otp};
use crate::Store;
use data_encoding::BASE32_NOPAD;
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use throne_model::*;
use zeroize::Zeroizing;

const BAD: Error = Error::InvalidInput;
const MAX_COUNT: usize = 256;
const MAX_SIZE: usize = 1024 * 1024;
const PREFIX: &str = "otpauth-migration://offline?data=";

pub(super) fn json_entry(mut v: Value) -> Result<Otp> {
    let m = v.as_object_mut().ok_or(BAD)?;
    if let Some(kind) = m.remove("type")
        && m.insert("kind".into(), kind).is_some()
    {
        return Err(BAD);
    }
    for field in ["algorithm", "kind"] {
        if let Some(Value::String(s)) = m.get_mut(field) {
            s.make_ascii_lowercase();
        }
    }
    let entry: Otp = serde_json::from_value(v).map_err(|_| BAD)?;
    key(&entry)?;
    Ok(entry)
}

fn json_batch(input: &str) -> Result<Vec<Otp>> {
    let data = strict_json(input.as_bytes(), MAX_SIZE)?;
    let entries = match data {
        Value::Array(rows) => rows,
        Value::Object(mut m) if m.contains_key("otp") => {
            if m.remove("version") != Some(json!(1)) || m.len() != 1 {
                return Err(BAD);
            }
            let Some(Value::Array(rows)) = m.remove("otp") else {
                return Err(BAD);
            };
            rows
        }
        other => vec![other],
    };
    if entries.is_empty() || entries.len() > MAX_COUNT {
        return Err(Error::LimitExceeded);
    }
    entries.into_iter().map(json_entry).collect()
}

fn number(buf: &mut &[u8]) -> Result<u64> {
    let mut n = 0;
    for shift in (0..64).step_by(7) {
        let (&b, rest) = buf.split_first().ok_or(BAD)?;
        *buf = rest;
        if shift == 63 && b > 1 {
            return Err(BAD);
        }
        n |= u64::from(b & 127) << shift;
        if b < 128 {
            if shift != 0 && b == 0 {
                return Err(BAD);
            }
            return Ok(n);
        }
    }
    Err(BAD)
}

fn bytes<'a>(buf: &mut &'a [u8], limit: usize) -> Result<&'a [u8]> {
    let n = usize::try_from(number(buf)?).map_err(|_| BAD)?;
    if n > limit {
        return Err(Error::LimitExceeded);
    }
    let (v, rest) = buf.split_at_checked(n).ok_or(BAD)?;
    *buf = rest;
    Ok(v)
}

fn entry(mut buf: &[u8]) -> Result<Otp> {
    let mut e = Otp::default();
    let mut seen = 0u16;
    while !buf.is_empty() {
        let tag = number(&mut buf)?;
        if tag > 63 {
            return Err(BAD);
        }
        let bit = 1 << (tag >> 3);
        if seen & bit != 0 {
            return Err(BAD);
        }
        seen |= bit;
        match tag {
            10 => e.secret = Secret(BASE32_NOPAD.encode(bytes(&mut buf, 640)?)),
            18 | 26 => {
                let v = std::str::from_utf8(bytes(&mut buf, 512)?)
                    .map_err(|_| BAD)?
                    .to_owned();
                if tag == 18 {
                    e.name = v;
                } else {
                    e.issuer = v;
                }
            }
            32 => {
                e.algorithm = match number(&mut buf)? {
                    0 | 1 => OtpAlgorithm::Sha1,
                    2 => OtpAlgorithm::Sha256,
                    3 => OtpAlgorithm::Sha512,
                    _ => return Err(Error::Unsupported),
                }
            }
            40 => {
                e.digits = match number(&mut buf)? {
                    0 | 1 => 6,
                    2 => 8,
                    _ => return Err(Error::Unsupported),
                }
            }
            48 => {
                e.kind = match number(&mut buf)? {
                    1 => OtpKind::Hotp,
                    0 | 2 => OtpKind::Totp,
                    _ => return Err(Error::Unsupported),
                }
            }
            56 => e.counter = number(&mut buf)?,
            _ => return Err(BAD),
        }
    }
    if let Some((issuer, name)) = e.name.split_once(':') {
        if !e.issuer.is_empty() && e.issuer != issuer {
            return Err(BAD);
        }
        e.issuer = issuer.to_owned();
        e.name = name.trim().to_owned();
    } else if e.name.is_empty() {
        e.name.clone_from(&e.issuer);
    }
    key(&e)?;
    Ok(e)
}

#[derive(Default)]
struct Batch {
    size: Option<u64>,
    id: Option<u64>,
    pages: BTreeMap<u64, Vec<Otp>>,
    count: usize,
}

impl Batch {
    fn page(&mut self, line: &str) -> Result<()> {
        let encoded = line.strip_prefix(PREFIX).ok_or(BAD)?;
        // The Qt exporter can produce a literal '+' in base64.
        let decoded = percent_decode_str(encoded).decode_utf8().map_err(|_| BAD)?;
        let data = Zeroizing::new(decode64(&decoded)?);
        let mut buf = data.as_slice();
        let mut fields = [None; 4];
        let mut entries = Vec::new();
        while !buf.is_empty() {
            let tag = number(&mut buf)?;
            match tag {
                10 => {
                    if self.count >= MAX_COUNT {
                        return Err(Error::LimitExceeded);
                    }
                    entries.push(entry(bytes(&mut buf, 4096)?)?);
                    self.count += 1;
                }
                16 | 24 | 32 | 40 => {
                    let field = &mut fields[(tag as usize >> 3) - 2];
                    if field.replace(number(&mut buf)?).is_some() {
                        return Err(BAD);
                    }
                }
                _ => return Err(BAD),
            }
        }
        let [version, size, index, id] = fields;
        let size = size.unwrap_or(1);
        let index = index.unwrap_or(0);
        if entries.is_empty()
            || version.unwrap_or(1) != 1
            || size > MAX_COUNT as u64
            || index >= size
            || size > 1 && id.is_none()
            || self.size.is_some_and(|n| n != size || self.id != id)
            || self.pages.insert(index, entries).is_some()
        {
            return Err(BAD);
        }
        self.size = Some(size);
        self.id = id;
        Ok(())
    }
    fn finish(self) -> Result<Vec<Otp>> {
        if Some(self.pages.len() as u64) != self.size {
            return Err(BAD);
        }
        Ok(self.pages.into_values().flatten().collect())
    }
}

fn parse(input: &str) -> Result<Vec<Otp>> {
    if input.len() > MAX_SIZE {
        return Err(Error::LimitExceeded);
    }
    let input = input.trim();
    if input.starts_with(['{', '[']) {
        return json_batch(input);
    }
    if input.is_empty() {
        return Err(BAD);
    }
    let lines = input.lines().map(str::trim).filter(|s| !s.is_empty());
    if input.starts_with(PREFIX) {
        let mut batch = Batch::default();
        for line in lines {
            batch.page(line)?;
        }
        batch.finish()
    } else {
        let mut out = Vec::new();
        for line in lines {
            if out.len() >= MAX_COUNT {
                return Err(Error::LimitExceeded);
            }
            out.push(parse_otp(line)?);
        }
        Ok(out)
    }
}

fn put_number(buf: &mut Vec<u8>, mut n: u64) {
    while n >= 128 {
        buf.push(n as u8 | 0x80);
        n >>= 7;
    }
    buf.push(n as u8);
}

fn put_bytes(buf: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
    buf.push(tag);
    put_number(buf, bytes.len() as u64);
    buf.extend_from_slice(bytes);
}

fn migration(entries: &[Otp]) -> Result<Secret> {
    let mut payload = Zeroizing::new(Vec::new());
    for e in entries {
        if !matches!(e.digits, 6 | 8) || e.kind == OtpKind::Totp && e.period != 30 {
            return Err(Error::Unsupported);
        }
        let mut fields = Zeroizing::new(Vec::new());
        put_bytes(&mut fields, 10, &key(e)?);
        put_bytes(&mut fields, 18, e.name.as_bytes());
        if !e.issuer.is_empty() {
            put_bytes(&mut fields, 26, e.issuer.as_bytes());
        }
        let algorithm = match e.algorithm {
            OtpAlgorithm::Sha1 => 1,
            OtpAlgorithm::Sha256 => 2,
            OtpAlgorithm::Sha512 => 3,
        };
        fields.extend_from_slice(&[
            32,
            algorithm,
            40,
            if e.digits == 6 { 1 } else { 2 },
            48,
            if e.kind == OtpKind::Totp { 2 } else { 1 },
        ]);
        if e.kind == OtpKind::Hotp {
            fields.push(56);
            put_number(&mut fields, e.counter);
        }
        put_bytes(&mut payload, 10, &fields);
    }
    payload.extend_from_slice(&[16, 1, 24, 1, 32, 0]);
    let raw = Zeroizing::new(standard64(&payload));
    let encoded = percent_encoding::utf8_percent_encode(&raw, percent_encoding::NON_ALPHANUMERIC);
    Ok(Secret(format!("{PREFIX}{encoded}")))
}

fn legacy_json(entries: &[Otp]) -> Result<Secret> {
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        let algorithm = match e.algorithm {
            OtpAlgorithm::Sha1 => "SHA1",
            OtpAlgorithm::Sha256 => "SHA256",
            OtpAlgorithm::Sha512 => "SHA512",
        };
        let mut v = json!({"name":e.name,"issuer":e.issuer,"type":e.kind,"algorithm":algorithm,"digits":e.digits,
            "secret":BASE32_NOPAD.encode(&key(e)?)});
        match e.kind {
            OtpKind::Totp => v["period"] = e.period.into(),
            OtpKind::Hotp => v["counter"] = e.counter.into(),
        }
        out.push(v);
    }
    Ok(Secret(json!({"version":1,"otp":out}).to_string()))
}

impl Store {
    pub fn import_otp_batch(&self, input: &str) -> Result<Vec<Id>> {
        let entries = parse(input)?;
        self.atomic(|| {
            entries
                .iter()
                .map(|e| self.put_otp(None, e, false))
                .collect()
        })
    }

    pub fn export_otp_batch(&self, ids: &[Id], format: OtpFormat) -> Result<Secret> {
        if ids.len() > MAX_COUNT {
            return Err(Error::LimitExceeded);
        }
        crate::batch(ids)?;
        let entries = ids
            .iter()
            .map(|id| self.get_otp(*id))
            .collect::<Result<Vec<_>>>()?;
        let result = match format {
            OtpFormat::Migration => migration(&entries)?,
            OtpFormat::Json => legacy_json(&entries)?,
            OtpFormat::Links => {
                let mut out = Secret::default();
                for e in entries {
                    if !out.0.is_empty() {
                        out.0.push('\n');
                    }
                    out.0.push_str(&export_otp(&e)?.0);
                }
                out
            }
        };
        if result.0.len() > MAX_SIZE {
            return Err(Error::LimitExceeded);
        }
        Ok(result)
    }
}
