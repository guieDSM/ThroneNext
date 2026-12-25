use crate::{Error, Quota, Result};
use base64::{Engine, engine::general_purpose};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Component, Path, PathBuf},
};
use url::{Host, Url};

pub const MAX_DOCUMENT: usize = 8 * 1024 * 1024;
pub const MAX_ASSET: usize = 32 * 1024 * 1024;
pub const MAX_FRAME: usize = 16 * 1024 * 1024;
pub const MAX_PROFILES: usize = 10_000;
pub const MAX_RULES: usize = 4096;
pub const MAX_NODES: usize = 250_000;
pub const MAX_DEPTH: usize = 32;
pub const MAX_PROFILE: usize = 256 * 1024;
#[cfg(windows)]
const WIN_EXTENDED_THRESHOLD: usize = 180;
#[cfg(windows)]
const WIN_MAX_PATH_UTF16: usize = 32_000;
#[cfg(windows)]
const WIN_MAX_COMPONENT_UTF16: usize = 255;

/// Validates an absolute local filesystem path, rejecting traversal components,
/// UNC/device prefixes, NTFS alternate data streams, invalid filename characters,
/// and Windows device names.
///
/// On Windows, local `Prefix::Disk` (`C:\...`) and already-canonicalized
/// `Prefix::VerbatimDisk` (`\\?\C:\...`) paths are both validated identically
/// (making `host_path` idempotent), while `\\?\UNC\...`, `\\?\Volume{...}`, and
/// `\\.\...` are strictly rejected. Paths approaching or exceeding `MAX_PATH`
/// are normalized to `\\?\C:\...` so Win32 APIs and SQLite operate cleanly
/// beyond 260 characters without relaxing path checks.
pub fn host_path(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Error::InvalidInput);
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        let raw = path.to_str().ok_or(Error::InvalidInput)?;
        let mut comps = path.components();
        let Some(Component::Prefix(prefix)) = comps.next() else {
            return Err(Error::InvalidInput);
        };
        let (drive, rest, verbatim) = match prefix.kind() {
            Prefix::Disk(drive) => (drive, raw.get(3..).ok_or(Error::InvalidInput)?, false),
            Prefix::VerbatimDisk(drive) => {
                if !raw.starts_with(r"\\?\")
                    || raw.as_bytes().get(5) != Some(&b':')
                    || raw.as_bytes().get(6) != Some(&b'\\')
                {
                    return Err(Error::InvalidInput);
                }
                (drive, raw.get(7..).ok_or(Error::InvalidInput)?, true)
            }
            _ => return Err(Error::InvalidInput),
        };
        if !drive.is_ascii_alphabetic() || !matches!(comps.next(), Some(Component::RootDir)) {
            return Err(Error::InvalidInput);
        }
        // Verbatim paths do not translate `/` and must not hide `.` or `..` segments.
        // `Path::components()` elides interior `.` segments, so inspect raw segments too.
        if (verbatim && rest.contains('/'))
            || rest.split(['/', '\\']).any(|seg| matches!(seg, "." | ".."))
        {
            return Err(Error::InvalidInput);
        }
        let mut canonical = String::with_capacity(path.as_os_str().len() + 4);
        canonical.push(char::from(drive));
        canonical.push_str(":\\");
        let mut first = true;
        for c in comps {
            let Component::Normal(seg) = c else {
                return Err(Error::InvalidInput);
            };
            let s = seg.to_str().ok_or(Error::InvalidInput)?;
            if s.is_empty()
                || s.chars().any(|ch| {
                    ch.is_ascii_control()
                        || matches!(ch, ':' | '/' | '\\' | '<' | '>' | '"' | '|' | '?' | '*')
                })
                || s.ends_with([' ', '.'])
            {
                return Err(Error::InvalidInput);
            }
            if s.encode_utf16().count() > WIN_MAX_COMPONENT_UTF16 {
                return Err(Error::LimitExceeded);
            }
            let stem = s
                .split('.')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_uppercase();
            if matches!(
                stem.as_str(),
                "CON" | "AUX" | "PRN" | "NUL" | "CLOCK$" | "CONIN$" | "CONOUT$"
            ) || ["COM", "LPT"].iter().any(|p| {
                stem.strip_prefix(p).is_some_and(|end| {
                    end.chars().count() == 1 && end.chars().all(char::is_numeric)
                })
            }) {
                return Err(Error::InvalidInput);
            }
            if !first {
                canonical.push('\\');
            }
            first = false;
            canonical.push_str(s);
        }
        let utf16_len = canonical.encode_utf16().count();
        if utf16_len > WIN_MAX_PATH_UTF16 {
            return Err(Error::LimitExceeded);
        }
        if utf16_len >= WIN_EXTENDED_THRESHOLD {
            let mut extended = String::with_capacity(canonical.len() + 4);
            extended.push_str(r"\\?\");
            extended.push_str(&canonical);
            Ok(PathBuf::from(extended))
        } else {
            Ok(PathBuf::from(canonical))
        }
    }
    #[cfg(not(windows))]
    {
        if path
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(|&b| b < 0x20 || b == 0x7f)
        {
            return Err(Error::InvalidInput);
        }
        if path
            .to_str()
            .is_some_and(|raw| raw.split('/').any(|seg| matches!(seg, "." | "..")))
        {
            return Err(Error::InvalidInput);
        }
        for c in path.components() {
            if matches!(c, Component::ParentDir | Component::CurDir) {
                return Err(Error::InvalidInput);
            }
        }
        Ok(path.to_path_buf())
    }
}

pub fn json_size<T: serde::Serialize + ?Sized>(value: &T) -> Result<usize> {
    struct CountingWriter(usize);
    impl std::io::Write for CountingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(buf.len());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, value).map_err(|_| Error::InvalidInput)?;
    Ok(counter.0)
}

pub fn subscription_quota(header: &str) -> Result<Quota> {
    text(header, 1024)?;
    let mut result = Quota::default();
    for field in header.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let (key, value) = field.split_once('=').ok_or(Error::InvalidSubscription)?;
        let value = value.trim();
        let key = key.trim().to_ascii_lowercase();
        if value.is_empty() {
            // Panels commonly send `expire=` for subscriptions without expiration.
            continue;
        }
        let number = value
            .parse::<u64>()
            .map_err(|_| Error::InvalidSubscription)?;
        let repeated = match key.as_str() {
            "upload" => result.upload.replace(number).is_some(),
            "download" => result.download.replace(number).is_some(),
            "total" => result.total.replace(number).is_some(),
            "expire" => result
                .expires_at
                .replace(i64::try_from(number).map_err(|_| Error::LimitExceeded)?)
                .is_some(),
            _ => continue,
        };
        if repeated {
            return Err(Error::InvalidSubscription);
        }
    }
    Ok(result)
}

pub fn text(s: &str, limit: usize) -> Result<&str> {
    if s.len() > limit {
        return Err(Error::LimitExceeded);
    }
    if s.trim().is_empty() || s.chars().any(|c| c.is_control() ||
        matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{200b}')) {
        return Err(Error::InvalidInput);
    }
    Ok(s)
}

pub fn domain(s: &str) -> Result<String> {
    let s = text(s, 1024)?.strip_suffix('.').unwrap_or(s);
    if s.contains(['/', '\\', '@', '%', ':', '?', '#', '*']) || s.chars().any(char::is_whitespace) {
        return Err(Error::InvalidInput);
    }
    let Host::Domain(name) = Host::parse(s).map_err(|_| Error::InvalidInput)? else {
        return Err(Error::InvalidInput);
    };
    if name.len() > 253
        || name.split('.').any(|part| {
            part.is_empty()
                || part.len() > 63
                || part.starts_with('-')
                || part.ends_with('-')
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return Err(Error::InvalidInput);
    }
    Ok(name)
}

pub fn host(s: &str) -> Result<String> {
    let plain = s
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(s);
    if let Ok(ip) = plain.parse::<IpAddr>() {
        if ip.is_unspecified() || ip.is_multicast() || ip == Ipv4Addr::BROADCAST {
            return Err(Error::InvalidInput);
        }
        return Ok(ip.to_string());
    }
    domain(s)
}

/// Conservative allowlist for remote subscriptions, including re-resolved addresses.
pub fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99)))
                || (a == 198 && matches!(b, 18 | 19)))
        }
        IpAddr::V6(v) => {
            let [a, b, ..] = v.segments();
            (0x2000..=0x3fff).contains(&a)
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                && !(a == 0x3fff && b < 0x1000)
                && v != Ipv6Addr::LOCALHOST
        }
    }
}

/// No credentials, fragment, parser-stripped controls or implicit local targets.
pub fn remote_url(input: &str) -> Result<Url> {
    text(input, 8192).map_err(|_| Error::InvalidUrl)?;
    if input.contains('\\') || input.chars().any(char::is_whitespace) {
        return Err(Error::InvalidUrl);
    }
    let u = Url::parse(input).map_err(|_| Error::InvalidUrl)?;
    if u.scheme() != "https"
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || u.port() == Some(0)
    {
        return Err(Error::InvalidUrl);
    }
    match u.host() {
        Some(Host::Domain(name)) => {
            let name = domain(name).map_err(|_| Error::InvalidUrl)?;
            if !name.contains('.')
                || [".localhost", ".local", ".internal", ".home.arpa", ".onion"]
                    .iter()
                    .any(|suffix| name.ends_with(suffix))
            {
                return Err(Error::InvalidUrl);
            }
        }
        Some(Host::Ipv4(ip)) if public_ip(ip.into()) => {}
        Some(Host::Ipv6(ip)) if public_ip(ip.into()) => {}
        _ => return Err(Error::InvalidUrl),
    }
    Ok(u)
}

pub fn decode64(input: &str) -> Result<Vec<u8>> {
    use general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    if input.is_empty() || input.len() > MAX_DOCUMENT {
        return Err(Error::InvalidInput);
    }
    let url = input.contains(['_', '-']);
    let engine = match (url, input.ends_with('=')) {
        (true, true) => URL_SAFE,
        (true, false) => URL_SAFE_NO_PAD,
        (false, true) => STANDARD,
        (false, false) => STANDARD_NO_PAD,
    };
    engine.decode(input).map_err(|_| Error::InvalidInput)
}

pub fn encode64(data: &[u8]) -> String {
    general_purpose::URL_SAFE_NO_PAD.encode(data)
}

pub fn standard64(data: &[u8]) -> String {
    general_purpose::STANDARD.encode(data)
}

struct Seed<'a> {
    remaining: &'a mut usize,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> std::result::Result<Value, D::Error> {
        if self.depth > MAX_DEPTH || *self.remaining == 0 {
            return Err(de::Error::custom("JSON budget exhausted"));
        }
        *self.remaining -= 1;
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seed<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded JSON value")
    }
    fn visit_unit<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("number"))
    }
    fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_string<E>(self, v: String) -> std::result::Result<Value, E> {
        Ok(v.into())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> std::result::Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(v) = access.next_element_seed(Seed {
            remaining: self.remaining,
            depth: self.depth + 1,
        })? {
            values.push(v);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> std::result::Result<Value, A::Error> {
        let mut map = serde_json::Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if key.len() > 1024 || map.contains_key(&key) {
                return Err(de::Error::custom("invalid key"));
            }
            let v = access.next_value_seed(Seed {
                remaining: self.remaining,
                depth: self.depth + 1,
            })?;
            map.insert(key, v);
        }
        Ok(Value::Object(map))
    }
}

pub fn strict_json(data: &[u8], max: usize) -> Result<Value> {
    if data.len() > max.min(MAX_FRAME) {
        return Err(Error::LimitExceeded);
    }
    let mut d = serde_json::Deserializer::from_slice(data);
    let mut remaining = MAX_NODES;
    let value = Seed {
        remaining: &mut remaining,
        depth: 0,
    }
    .deserialize(&mut d)
    .map_err(|_| Error::InvalidInput)?;
    d.end().map_err(|_| Error::InvalidInput)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_duplicate_and_trailing_json() {
        for data in [r#"{"x":1,"\u0078":2}"#, r#"[{"s":2,"s":3}]"#, "{} {}"] {
            assert!(strict_json(data.as_bytes(), 100).is_err());
        }
        let deep = format!("{}0{}", "[".repeat(33), "]".repeat(33));
        assert!(strict_json(deep.as_bytes(), 100).is_err());
        assert_eq!(
            strict_json(br#"{"x": [1, -2, null, true, 0.5]}"#, 100).unwrap()["x"][1],
            -2
        );
    }

    #[test]
    fn networks_and_idna() {
        assert_eq!(domain("BÜCHER.example.").unwrap(), "xn--bcher-kva.example");
        for v in [
            "http://example.org",
            "https://user@site.example/",
            "https://127.1/",
            "https://[::ffff:127.0.0.1]/",
            "https://host.local/",
            "https://[fc00::1]/",
            "https://169.254.169.254/",
            "https://site.example/\nq",
            "https://100.64.1.1/",
        ] {
            assert_eq!(remote_url(v), Err(Error::InvalidUrl), "{v}");
        }
        assert!(remote_url("https://sub.example/token").is_ok());
        assert!(public_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn base64_formats() {
        for data in ["+/8=", "+/8", "-_8=", "-_8"] {
            assert_eq!(decode64(data).unwrap(), [251, 255]);
        }
        assert!(decode64("ab=!").is_err());
    }

    #[test]
    fn quota_handles_empty_expire_and_json_size_matches_vec() {
        let q = subscription_quota("upload=10; download=20; total=100; expire=").unwrap();
        assert_eq!(q.upload, Some(10));
        assert_eq!(q.download, Some(20));
        assert_eq!(q.total, Some(100));
        assert_eq!(q.expires_at, None);
        assert!(subscription_quota("upload=abc").is_err());
        let val = serde_json::json!({"k":"value","n":[1,2,3]});
        assert_eq!(
            json_size(&val).unwrap(),
            serde_json::to_vec(&val).unwrap().len()
        );
    }

    #[test]
    fn host_path_validates_and_handles_long_windows_paths() {
        assert!(host_path(Path::new("relative/path")).is_err());
        #[cfg(not(windows))]
        {
            for bad in [
                "/tmp/bad\nname",
                "/tmp/bad\rname",
                "/tmp/bad\tname",
                "/tmp/bad\x01name",
                "/tmp/bad\0name",
                "/tmp/a/./b",
                "/tmp/a/../b",
            ] {
                assert_eq!(host_path(Path::new(bad)), Err(Error::InvalidInput), "{bad}");
            }
        }
        #[cfg(windows)]
        {
            for bad in [
                r"\\host\share\db",
                r"\\?\UNC\host\share\db",
                r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\foo",
                r"\\.\PhysicalDrive0",
                r"\\?\C:\foo\..\bar",
                r"\\?\C:\foo\.\bar",
                r"\\?\C:\foo/bar",
                r"\\?\C:\NUL.txt",
                r"\\?\C:\file:stream",
                r"C:\foo\..\bar",
                r"C:\foo\.\bar",
                r"C:\NUL.txt",
                r"C:\CLOCK$",
                r"C:\COM1",
                r"C:\file:stream",
                r"C:\folder.\p",
                r"C:\folder \p",
                r"C:\bad<name",
                r"C:\bad>name",
                "C:\\bad\"name",
                r"C:\bad|name",
                r"C:\bad?name",
                r"C:\bad*name",
                "C:\\bad\rname",
                "C:\\bad\nname",
                "C:\\bad\tname",
                "C:\\bad\x01name",
                "C:\\bad\x1fname",
            ] {
                assert_eq!(host_path(Path::new(bad)), Err(Error::InvalidInput), "{bad}");
            }
            let short = host_path(Path::new(r"C:\Users\demo\ThroneNext")).unwrap();
            assert_eq!(short, Path::new(r"C:\Users\demo\ThroneNext"));
            assert_eq!(host_path(&short), Ok(short.clone()));
            assert_eq!(
                host_path(Path::new(r"\\?\C:\Users\demo\ThroneNext")),
                Ok(short)
            );

            let mut long = PathBuf::from(r"C:\deep");
            for i in 0..8 {
                long.push(format!("segment-{i:02}-{}", "a".repeat(30)));
            }
            assert!(long.to_str().unwrap().len() >= 260);
            let extended = host_path(&long).unwrap();
            assert!(extended.to_str().unwrap().starts_with(r"\\?\C:\deep\"));
            // Idempotency for already-extended local verbatim paths (XCORE-01).
            assert_eq!(host_path(&extended), Ok(extended.clone()));

            let too_long_seg = format!(r"C:\{}", "x".repeat(256));
            assert_eq!(
                host_path(Path::new(&too_long_seg)),
                Err(Error::LimitExceeded)
            );

            let mut huge = PathBuf::from(r"C:\x");
            for i in 0..200 {
                huge.push(format!("s{i:03}_{}", "b".repeat(170)));
            }
            assert_eq!(host_path(&huge), Err(Error::LimitExceeded));
        }
    }
}
