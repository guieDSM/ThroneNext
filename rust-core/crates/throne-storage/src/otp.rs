use crate::{DbResultExt, Store, require_row};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use percent_encoding::percent_decode_str;
use rusqlite::params;
use std::collections::HashSet;
use throne_model::*;
use url::Url;
use zeroize::Zeroizing;

mod batch;

pub(super) fn key(e: &Otp) -> Result<Zeroizing<Vec<u8>>> {
    text(&e.name, 256)?;
    if !e.issuer.is_empty() {
        text(&e.issuer, 256)?;
    }
    if e.name.contains(':')
        || e.issuer.contains(':')
        || !(4..=10).contains(&e.digits)
        || !(1..=3600).contains(&e.period)
        || e.secret.0.len() > 1024
        || e.kind == OtpKind::Totp && e.counter != 0
        || e.counter > i64::MAX as u64
    {
        return Err(Error::InvalidInput);
    }
    let raw = Zeroizing::new(
        e.secret
            .0
            .trim()
            .trim_end_matches('=')
            .replace([' ', '-'], "")
            .to_ascii_uppercase(),
    );
    let bytes = Zeroizing::new(
        BASE32_NOPAD
            .decode(raw.as_bytes())
            .map_err(|_| Error::InvalidInput)?,
    );
    if bytes.is_empty() {
        return Err(Error::InvalidInput);
    }
    Ok(bytes)
}
fn code(e: &Otp, at: i64) -> Result<OtpCode> {
    let secret = key(e)?;
    let (counter, remaining) = match e.kind {
        OtpKind::Hotp => (e.counter, None),
        OtpKind::Totp => {
            let t = u64::try_from(at).map_err(|_| Error::InvalidInput)?;
            let period = u64::from(e.period);
            (t / period, Some((period - t % period) as u32))
        }
    };
    macro_rules! tag {
        ($digest:ty) => {{
            let mut mac = Hmac::<$digest>::new_from_slice(&secret).map_err(|_| Error::Internal)?;
            mac.update(&counter.to_be_bytes());
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }};
    }
    let digest = match e.algorithm {
        OtpAlgorithm::Sha1 => tag!(sha1::Sha1),
        OtpAlgorithm::Sha256 => tag!(sha2::Sha256),
        OtpAlgorithm::Sha512 => tag!(sha2::Sha512),
    };
    let offset = usize::from(digest[digest.len() - 1] & 15);
    let number = u32::from_be_bytes(
        digest[offset..offset + 4]
            .try_into()
            .map_err(|_| Error::Internal)?,
    ) & 0x7fff_ffff;
    let digits = usize::from(e.digits);
    let value = u64::from(number) % 10u64.pow(e.digits.into());
    Ok(OtpCode {
        code: Secret(format!("{value:0digits$}")),
        remaining,
    })
}

pub fn parse_otp(input: &str) -> Result<Otp> {
    if input.len() > 4096 {
        return Err(Error::LimitExceeded);
    }
    if !input.starts_with('{') {
        text(input, 4096)?;
    }
    let mut e = Otp {
        digits: 6,
        period: 30,
        ..Otp::default()
    };
    if input.starts_with('{') {
        e = batch::json_entry(strict_json(input.as_bytes(), 4096)?)?;
    } else if input.starts_with("otpauth://") {
        let u = Url::parse(input).map_err(|_| Error::InvalidUrl)?;
        if u.port().is_some()
            || u.password().is_some()
            || !u.username().is_empty()
            || u.fragment().is_some()
        {
            return Err(Error::InvalidUrl);
        }
        e.kind = match u.host_str() {
            Some("totp") => OtpKind::Totp,
            Some("hotp") => OtpKind::Hotp,
            _ => return Err(Error::InvalidInput),
        };
        let label = percent_decode_str(u.path().strip_prefix('/').ok_or(Error::InvalidInput)?)
            .decode_utf8()
            .map_err(|_| Error::InvalidInput)?;
        (e.issuer, e.name) = if let Some((issuer, name)) = label.split_once(':') {
            (issuer.to_owned(), name.trim().into())
        } else {
            (String::new(), label.into())
        };
        let mut seen = HashSet::new();
        for (k, v) in u.query_pairs() {
            if !seen.insert(k.clone()) {
                return Err(Error::InvalidInput);
            }
            match k.as_ref() {
                "secret" => e.secret = Secret(v.into_owned()),
                "issuer" if e.issuer.is_empty() || e.issuer == v => e.issuer = v.into_owned(),
                "digits" => e.digits = v.parse().map_err(|_| Error::InvalidInput)?,
                "period" => e.period = v.parse().map_err(|_| Error::InvalidInput)?,
                "counter" => e.counter = v.parse().map_err(|_| Error::InvalidInput)?,
                "algorithm" => {
                    e.algorithm = match v.to_ascii_uppercase().as_str() {
                        "SHA1" => OtpAlgorithm::Sha1,
                        "SHA256" => OtpAlgorithm::Sha256,
                        "SHA512" => OtpAlgorithm::Sha512,
                        _ => return Err(Error::Unsupported),
                    }
                }
                _ => return Err(Error::InvalidInput),
            }
        }
        if e.kind == OtpKind::Hotp && !seen.contains("counter") {
            return Err(Error::InvalidInput);
        }
    } else {
        e.name = "OTP".into();
        e.secret = Secret(input.into());
    }
    key(&e)?;
    Ok(e)
}

pub fn export_otp(e: &Otp) -> Result<Secret> {
    let secret = Zeroizing::new(BASE32_NOPAD.encode(&key(e)?));
    let algo = match e.algorithm {
        OtpAlgorithm::Sha1 => "SHA1",
        OtpAlgorithm::Sha256 => "SHA256",
        OtpAlgorithm::Sha512 => "SHA512",
    };
    let mut url = Url::parse(match e.kind {
        OtpKind::Totp => "otpauth://totp",
        OtpKind::Hotp => "otpauth://hotp",
    })
    .map_err(|_| Error::Internal)?;
    let label = if e.issuer.is_empty() {
        e.name.clone()
    } else {
        format!("{}:{}", e.issuer, e.name)
    };
    url.path_segments_mut()
        .map_err(|_| Error::Internal)?
        .push(&label);
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("secret", &secret)
            .append_pair("algorithm", algo)
            .append_pair("digits", &e.digits.to_string());
        if !e.issuer.is_empty() {
            q.append_pair("issuer", &e.issuer);
        }
        match e.kind {
            OtpKind::Totp => q.append_pair("period", &e.period.to_string()),
            OtpKind::Hotp => q.append_pair("counter", &e.counter.to_string()),
        };
    }
    Ok(Secret(url.into()))
}

impl Store {
    pub fn save_otp(&self, id: Option<Id>, entry: &Otp) -> Result<Id> {
        self.atomic(|| self.put_otp(id, entry, false))
    }
    pub(super) fn put_otp(&self, id: Option<Id>, entry: &Otp, migrating: bool) -> Result<Id> {
        key(entry)?;
        let kind = i64::from(entry.kind == OtpKind::Hotp);
        let id = if let Some(id) = id.filter(|_| !migrating) {
            id
        } else {
            let n=self.db.execute("INSERT INTO otp(id,position,name,issuer,kind) SELECT ?,COALESCE(MAX(position)+1,0),?,?,? FROM otp HAVING COUNT(*)<4096",
                params![id,entry.name,entry.issuer,kind]).db()?;
            if n != 1 {
                return Err(Error::LimitExceeded);
            }
            self.db.last_insert_rowid()
        };
        require_row(
            self.db
                .execute(
                    "UPDATE otp SET name=?,issuer=?,kind=?,body=? WHERE id=?",
                    params![
                        entry.name,
                        entry.issuer,
                        kind,
                        self.vault.seal("otp", id, entry)?,
                        id
                    ],
                )
                .db()?,
        )?;
        Ok(id)
    }
    pub fn order_otp(&self, ids: &[Id]) -> Result<()> {
        crate::batch(ids)?;
        self.atomic(|| {
            let n: usize = self
                .db
                .query_row("SELECT count(*) FROM otp", [], |r| r.get(0))
                .db()?;
            if n != ids.len() {
                return Err(Error::Conflict);
            }
            let mut st = self
                .db
                .prepare_cached("UPDATE otp SET position=? WHERE id=?")
                .db()?;
            for (position, id) in ids.iter().enumerate() {
                require_row(st.execute(params![position, id]).db()?)?;
            }
            Ok(())
        })
    }
    pub fn list_otp(&self) -> Result<Vec<OtpInfo>> {
        let mut query = self
            .db
            .prepare_cached("SELECT id,name,issuer,kind FROM otp ORDER BY position,id LIMIT 4096")
            .db()?;
        query
            .query_map([], |r| {
                Ok(OtpInfo {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    issuer: r.get(2)?,
                    kind: if r.get::<_, bool>(3)? {
                        OtpKind::Hotp
                    } else {
                        OtpKind::Totp
                    },
                })
            })
            .db()?
            .collect::<rusqlite::Result<Vec<_>>>()
            .db()
    }
    pub(super) fn get_otp(&self, id: Id) -> Result<Otp> {
        let data: Vec<u8> = self
            .db
            .query_row("SELECT body FROM otp WHERE id=?", [id], |r| r.get(0))
            .db()?;
        self.vault.open("otp", id, &data)
    }
    pub fn otp_export(&self, id: Id) -> Result<Secret> {
        export_otp(&self.get_otp(id)?)
    }
    pub fn delete_otp(&self, id: Id) -> Result<()> {
        require_row(self.db.execute("DELETE FROM otp WHERE id=?", [id]).db()?)
    }
    pub fn otp_code(&self, id: Id) -> Result<OtpCode> {
        self.atomic(|| {
            let mut e = self.get_otp(id)?;
            let result = code(&e, now())?;
            if e.kind == OtpKind::Hotp {
                e.counter = e.counter.checked_add(1).ok_or(Error::LimitExceeded)?;
                self.put_otp(Some(id), &e, false)?;
            }
            Ok(result)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc_6238_vectors() {
        for (algorithm, len, expected) in [
            (OtpAlgorithm::Sha1, 20, "94287082"),
            (OtpAlgorithm::Sha256, 32, "46119246"),
            (OtpAlgorithm::Sha512, 64, "90693936"),
        ] {
            let e = Otp {
                name: "Test".into(),
                digits: 8,
                period: 30,
                algorithm,
                secret: Secret(BASE32_NOPAD.encode(&b"1234567890".repeat(7)[..len])),
                ..Otp::default()
            };
            let result = code(&e, 59).unwrap();
            assert_eq!(result.code.0, expected);
            assert_eq!(result.remaining, Some(1));
            assert_eq!(parse_otp(&export_otp(&e).unwrap().0).unwrap(), e);
        }
    }
    #[test]
    fn hotp_advances_inside_transaction() {
        let db = Store::memory().unwrap();
        let e = parse_otp(
            "otpauth://hotp/Fixture:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0",
        )
        .unwrap();
        let id = db.save_otp(None, &e).unwrap();
        assert_eq!(db.otp_code(id).unwrap().code.0, "755224");
        assert_eq!(db.otp_code(id).unwrap().code.0, "287082");
        assert_eq!(parse_otp(&db.otp_export(id).unwrap().0).unwrap().counter, 2);
        assert!(parse_otp("otpauth://hotp/test?secret=AAA&secret=AAA").is_err());
    }
}
