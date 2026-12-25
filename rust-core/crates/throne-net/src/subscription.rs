use crate::{body, map_error, remote};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use throne_model::*;
use url::Url;

pub struct Downloaded {
    pub data: Secret,
    pub quota: Quota,
    pub title: Option<String>,
}

pub use throne_model::subscription_quota as quota;

fn redirect(current: &Url, location: &str) -> Result<Url> {
    text(location, 8192)?;
    let next = current.join(location).map_err(|_| Error::InvalidUrl)?;
    if current.origin() != next.origin() {
        return Err(Error::InvalidUrl);
    }
    remote_url(next.as_str())
}

fn fetch(
    source: &Secret,
    hwid: Option<&Secret>,
    cancel: &AtomicBool,
) -> Result<ureq::http::Response<ureq::Body>> {
    let mut url = remote_url(&source.0)?;
    if let Some(value) = hwid
        && !text(&value.0, 128)?.is_ascii()
    {
        return Err(Error::InvalidInput);
    }
    let budget = Duration::from_secs(25);
    let start = Instant::now();
    let agent = remote(budget);
    for _ in 0..=3 {
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        let remaining = budget.checked_sub(start.elapsed()).ok_or(Error::Timeout)?;
        let mut request = agent
            .get(url.as_str())
            .config()
            .timeout_global(Some(remaining))
            .build()
            .header("Accept-Encoding", "identity")
            .header("User-Agent", "ThroneNext/1");
        if let Some(value) = hwid {
            request = request.header("X-HWID", value.0.as_str());
        }
        let response = request.call().map_err(map_error)?;
        let header = |key: &str| response.headers().get(key).and_then(|h| h.to_str().ok());
        if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            url = redirect(&url, header("location").ok_or(Error::InvalidUrl)?)?;
            continue;
        }
        if response.status().as_u16() != 200 {
            return Err(Error::Network);
        }
        return Ok(response);
    }
    Err(Error::LimitExceeded)
}

pub fn download_asset(source: &Secret, cancel: &AtomicBool) -> Result<Vec<u8>> {
    let response = fetch(source, None, cancel)?;
    let data = body(response, MAX_ASSET)?;
    if cancel.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    Ok(data)
}

fn truthy(value: &str) -> bool {
    let v = value.trim();
    v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes")
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn content_disposition_title(raw: &str) -> Option<String> {
    for part in raw.split(';').skip(1) {
        let (k, v) = part.split_once('=')?;
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("filename*") {
            let encoded = val
                .strip_prefix("UTF-8''")
                .or_else(|| val.strip_prefix("utf-8''"))?;
            let decoded = percent_decode(encoded)?;
            let name = decoded.rsplit(['/', '\\']).next()?.trim();
            return text(name, 256).ok().map(str::to_owned);
        }
        if key.eq_ignore_ascii_case("filename") {
            let unquoted = val.trim_matches('"');
            let name = unquoted.rsplit(['/', '\\']).next()?.trim();
            return text(name, 256).ok().map(str::to_owned);
        }
    }
    None
}

pub fn download(source: &Secret, hwid: Option<&Secret>, cancel: &AtomicBool) -> Result<Downloaded> {
    let response = fetch(source, hwid, cancel)?;
    let header = |key: &str| response.headers().get(key).and_then(|h| h.to_str().ok());
    if header("x-hwid-limit").is_some_and(truthy)
        || header("x-hwid-not-supported").is_some_and(truthy)
    {
        return Err(Error::InvalidSubscription);
    }
    let usage = header("subscription-userinfo")
        .map(quota)
        .transpose()?
        .unwrap_or_default();
    let title = header("profile-title")
        .and_then(|raw| {
            let trimmed = raw.trim();
            let plain = if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("base64:") {
                String::from_utf8(decode64(&trimmed[7..]).ok()?).ok()?
            } else {
                trimmed.into()
            };
            text(&plain, 256).ok()?;
            Some(plain)
        })
        .or_else(|| header("content-disposition").and_then(content_disposition_title));
    let data =
        String::from_utf8(body(response, MAX_DOCUMENT)?).map_err(|_| Error::InvalidSubscription)?;
    if cancel.load(Ordering::Relaxed) {
        return Err(Error::Cancelled);
    }
    Ok(Downloaded {
        data: Secret(data),
        quota: usage,
        title,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_redirects_away_from_provider() {
        let u = remote_url("https://sub.example/private").unwrap();
        assert_eq!(redirect(&u, "/next").unwrap().path(), "/next");
        for value in [
            "http://sub.example/",
            "//other.example/",
            "https://127.0.0.1/",
            "https://user@sub.example/",
            "https://sub.example:444/",
        ] {
            assert!(redirect(&u, value).is_err());
        }
    }
    #[test]
    fn usage_is_bounded() {
        let q = quota("upload=123; download=47; total=1000; expire=800").unwrap();
        assert_eq!(
            (q.upload, q.download, q.total, q.expires_at),
            (Some(123), Some(47), Some(1000), Some(800))
        );
        assert!(quota("upload=1;upload=0").is_err());
        assert!(quota("expire=18446744073709551615").is_err());
    }
    #[test]
    fn cancelled_before_dns() {
        assert!(matches!(
            download(
                &Secret("https://sub.example/".into()),
                None,
                &AtomicBool::new(true)
            ),
            Err(Error::Cancelled)
        ));
    }
    #[test]
    fn content_disposition_and_truthy_headers() {
        assert!(truthy("TRUE") && truthy("yes") && truthy(" 1 ") && !truthy("false"));
        assert_eq!(
            content_disposition_title("attachment; filename*=UTF-8''My%20Sub.txt").as_deref(),
            Some("My Sub.txt")
        );
        assert_eq!(
            content_disposition_title("attachment; filename=\"../evil/Name.yaml\"").as_deref(),
            Some("Name.yaml")
        );
        assert!(content_disposition_title("attachment; filename=\"bad\x00name\"").is_none());
    }
}
