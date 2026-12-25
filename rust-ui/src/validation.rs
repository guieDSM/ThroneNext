//! Fast checks for editable fields. The core must still validate every mutation.
use ipnet::IpNet;
use std::net::IpAddr;
use url::{Host, Url};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Issue {
    Name,
    Host,
    Port,
    Endpoint,
    NoListener,
    ProxyAuth,
    Tls,
    TimeServer,
    DnsAnswer,
    Dns,
    SystemDns,
    Bypass,
    Url,
    Interval,
    Address,
    Application,
    Duplicate,
    EmptySelection,
    InvalidRoute,
    InvalidProfile,
    Chain,
    Selector,
    Pattern,
    RuleTag,
    Checksum,
    Password,
    Uuid,
    Json,
    GroupNotEmpty,
    TooLarge,
    Encoding,
    Permission,
    Busy,
    Missing,
    Active,
    Last,
    Unsupported,
    Timeout,
    Offline,
    CoreExit,
    Protocol,
    Conflict,
    File,
    Clipboard,
    Shortcut,
    NoQr,
    Network,
    EngineMissing,
    EngineStopped,
    Recovery,
    Cancelled,
    Storage,
}

pub type Checked<T> = Result<T, Issue>;

pub(crate) fn is_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{061c}'
    )
}

pub(crate) fn is_zero_width(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200d}' | '\u{feff}' | '\u{2060}')
}

pub(crate) fn is_windows_reserved_name(segment: &str) -> bool {
    let stem = segment
        .split('.')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON" | "AUX" | "PRN" | "NUL" | "CLOCK$" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|prefix| {
        stem.strip_prefix(prefix)
            .is_some_and(|end| end.len() == 1 && end.as_bytes()[0].is_ascii_digit())
    })
}

pub fn name(value: &str) -> Checked<String> {
    let value = value.trim();
    if crate::core_client::dto::text(value, 256).is_err()
        || value.chars().count() > 128
        || value.chars().any(is_bidi)
    {
        return Err(Issue::Name);
    }
    Ok(value.to_owned())
}

pub fn port(value: &str) -> Checked<u16> {
    value
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or(Issue::Port)
}

pub fn interval(value: &str) -> Checked<u32> {
    value
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|m| (30..=43200).contains(m))
        .ok_or(Issue::Interval)
}

pub fn host(value: &str) -> Checked<String> {
    let value = value.trim().trim_end_matches('.');
    if value.is_empty()
        || value.contains(['/', '\\', '#', '?', '@', '%'])
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_bidi(c) || is_zero_width(c))
    {
        return Err(Issue::Host);
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    match Host::parse(value).map_err(|_| Issue::Host)? {
        Host::Domain(s) => {
            if s.len() > 253
                || !s.split('.').all(|part| {
                    (1..=63).contains(&part.len())
                        && !part.starts_with('-')
                        && !part.ends_with('-')
                        && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            {
                return Err(Issue::Host);
            }
            Ok(s)
        }
        Host::Ipv6(ip) => Ok(ip.to_string()),
        // Reject abbreviated and non-decimal IPv4 forms.
        Host::Ipv4(_) => Err(Issue::Host),
    }
}

pub fn web_url(value: &str) -> Checked<Url> {
    let value = value.trim();
    if value.contains('\\')
        || value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_bidi(c) || is_zero_width(c))
        || !value.contains("://")
    {
        return Err(Issue::Url);
    }
    let url = Url::parse(value).map_err(|_| Issue::Url)?;
    if !matches!(url.scheme(), "https" | "http")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port() == Some(0)
    {
        return Err(Issue::Url);
    }
    host(url.host_str().ok_or(Issue::Url)?).map_err(|_| Issue::Url)?;
    Ok(url)
}

pub fn resolver(value: &str) -> Checked<()> {
    if value.len() > 2048
        || value
            .chars()
            .any(|c| c.is_control() || is_bidi(c) || is_zero_width(c))
    {
        return Err(Issue::Dns);
    }
    if matches!(value, "local" | "localhost")
        || value.parse::<IpAddr>().is_ok() && crate::core_client::dto::host(value).is_ok()
    {
        return Ok(());
    }
    let url = Url::parse(value).map_err(|_| Issue::Dns)?;
    if !matches!(url.scheme(), "https" | "tls" | "quic" | "udp" | "tcp")
        || url.port() == Some(0)
        || url.query().is_some()
        || url.fragment().is_some()
        || value.contains('\\')
        || (url.scheme() != "https" && !matches!(url.path(), "" | "/"))
        || !url.username().is_empty()
        || url.password().is_some()
        || value.chars().any(char::is_whitespace)
        || crate::core_client::dto::host(url.host_str().ok_or(Issue::Dns)?).is_err()
    {
        return Err(Issue::Dns);
    }
    Ok(())
}

/// Preserve an explicit CIDR, otherwise use precisely one IP or a registrable
/// domain. A URL path or query must never reach the stored rule.
pub fn site(value: &str) -> Checked<String> {
    let value = value.trim();
    if let Ok(net) = value.parse::<IpNet>() {
        return Ok(net.trunc().to_string());
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(IpNet::from(ip).to_string());
    }
    if let Some((prefix, _)) = value.split_once('/')
        && prefix.parse::<IpAddr>().is_ok()
    {
        return Err(Issue::Address);
    }
    let input = if value.contains("://") {
        value.to_owned()
    } else {
        format!("https://{value}")
    };
    let url = web_url(&input).map_err(|_| Issue::Address)?;
    match url.host().ok_or(Issue::Address)? {
        Host::Domain(s) => psl::domain_str(s.trim_end_matches('.'))
            .map(str::to_owned)
            .ok_or(Issue::Address),
        Host::Ipv4(ip) => Ok(IpNet::from(IpAddr::V4(ip)).to_string()),
        Host::Ipv6(ip) => Ok(IpNet::from(IpAddr::V6(ip)).to_string()),
    }
}

pub fn application(value: &str) -> Checked<String> {
    let value = value.trim().trim_matches('"');
    let path = value.as_bytes();
    let windows = path.len() > 3
        && path[0].is_ascii_alphabetic()
        && path[1] == b':'
        && matches!(path[2], b'\\' | b'/')
        && value.to_ascii_lowercase().ends_with(".exe");
    if !(windows || (value.starts_with('/') && !value.starts_with("//")))
        || value.ends_with('/')
        || (windows && value[2..].contains(':'))
        || value.contains(['*', '?', '"', '|', '<', '>'])
        || value
            .chars()
            .any(|c| c.is_control() || is_bidi(c) || is_zero_width(c))
        || value.split(['/', '\\']).any(|s| matches!(s, ".." | "."))
        || (windows
            && value[3..]
                .split(['/', '\\'])
                .any(|seg| seg.ends_with([' ', '.']) || is_windows_reserved_name(seg)))
    {
        return Err(Issue::Application);
    }
    Ok(if windows {
        value.replace('/', "\\")
    } else {
        value.to_owned()
    })
}

pub fn system_dns(dns: &crate::core_client::dto::Dns) -> Checked<()> {
    resolver(&dns.direct)?;
    let ip = dns.direct.parse::<IpAddr>().ok().or_else(|| {
        let url = Url::parse(&dns.direct).ok()?;
        url.host_str()?
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .ok()
    });
    if dns.listen_port != Some(53) || ip.is_none_or(|ip| ip.is_loopback()) {
        return Err(Issue::SystemDns);
    }
    Ok(())
}

pub fn listener(
    value: &crate::core_client::dto::Settings,
    plan: &crate::model::Start,
) -> Checked<()> {
    if !value.mixed_enabled && (plan.system_proxy || !plan.tun && value.dns.listen_port.is_none()) {
        return Err(Issue::NoListener);
    }
    Ok(())
}

pub fn settings(value: &crate::core_client::dto::Settings) -> Checked<()> {
    if let Some(auth) = &value.mixed_auth {
        use crate::core_client::dto::text;
        if text(&auth.username.0, 255).is_err()
            || auth.username.0.contains(':')
            || text(&auth.password.0, 255).is_err()
        {
            return Err(Issue::ProxyAuth);
        }
    }
    if value.tls.fingerprint.as_ref().is_some_and(|name| {
        name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    }) || value.tls.custom_fragment.as_ref().is_some_and(|f| {
        let [low, high] = f.size_bytes;
        let [fast, slow] = f.sleep_ms;
        low == 0 || low > high || high > 16384 || fast > slow || slow > 1000
    }) {
        return Err(Issue::Tls);
    }
    if let Some(ntp) = &value.ntp
        && (crate::core_client::dto::host(&ntp.server).is_err()
            || ntp.port == 0
            || !(60..=86400).contains(&ntp.interval_secs))
    {
        return Err(Issue::TimeServer);
    }
    if value.dns.answers.len() > 128
        || value
            .dns
            .answers
            .iter()
            .any(|a| a.selectors.is_empty() || (a.ipv4.is_none() && a.ipv6.is_none()))
    {
        return Err(Issue::DnsAnswer);
    }
    if value.bypass.len() > 128
        || value.bypass.iter().any(|s| {
            s.is_empty()
                || s.len() > 253
                || (s != "<local>"
                    && !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-*.[]:".contains(&b)))
        })
    {
        return Err(Issue::Bypass);
    }
    if value.tun.auto_redirect && !cfg!(target_os = "linux") {
        return Err(Issue::Unsupported);
    }
    resolver(&value.dns.direct)?;
    resolver(&value.dns.remote)?;
    if matches!(value.dns.remote.as_str(), "local" | "localhost")
        || value.dns.cache_capacity > 1_048_576
        || value.dns.listen_port == Some(0)
        || value.mixed_enabled && value.dns.listen_port == Some(value.mixed_port)
    {
        return Err(Issue::Dns);
    }
    let v4 = value
        .tun
        .ipv4
        .parse::<ipnet::Ipv4Net>()
        .map_err(|_| Issue::Address)?;
    if !v4.addr().is_private()
        || !(16..=30).contains(&v4.prefix_len())
        || v4.addr() == v4.network()
        || v4.addr() == v4.broadcast()
        || value.tun.ipv6.as_ref().is_some_and(|v| {
            !v.parse::<ipnet::Ipv6Net>()
                .is_ok_and(|n| n.addr().is_unique_local() && (48..=126).contains(&n.prefix_len()))
        })
        || !(1280..=9000).contains(&value.tun.mtu)
    {
        return Err(Issue::Address);
    }
    for minutes in [value.refresh_minutes, value.route_refresh_minutes] {
        if minutes != 0 {
            interval(&minutes.to_string())?;
        }
    }
    crate::core_client::dto::remote_url(&value.test_url).map_err(|_| Issue::Url)?;
    if !(1..=16).contains(&value.test_concurrency)
        || !(250..=60000).contains(&value.test_timeout_ms)
        || !(1..=3650).contains(&value.retention_days)
    {
        return Err(Issue::Endpoint);
    }
    Ok(())
}

pub fn name_filter(input: &str) -> Checked<Option<regex::Regex>> {
    if input.is_empty() {
        return Ok(None);
    }
    crate::core_client::dto::text(input, 512).map_err(|_| Issue::Pattern)?;
    regex::RegexBuilder::new(input)
        .case_insensitive(true)
        .size_limit(128 * 1024)
        .dfa_size_limit(128 * 1024)
        .nest_limit(32)
        .build()
        .map(Some)
        .map_err(|_| Issue::Pattern)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tls_settings_validate_names_and_ordered_bounds() {
        use crate::core_client::dto::{CustomFragment, Settings};
        let mut s = Settings::default();
        s.tls.fingerprint = Some("invalid name".into());
        assert_eq!(settings(&s), Err(Issue::Tls));
        s.tls.fingerprint = Some("chrome".into());
        for (size_bytes, sleep_ms) in [
            ([0, 1], [0, 1]),
            ([1, 16385], [1, 1]),
            ([1, 2], [5, 4]),
            ([2, 1], [0, 1]),
            ([1, 2], [0, 1001]),
        ] {
            s.tls.custom_fragment = Some(CustomFragment {
                size_bytes,
                sleep_ms,
            });
            assert_eq!(settings(&s), Err(Issue::Tls));
        }
        s.tls.custom_fragment = Some(CustomFragment {
            size_bytes: [1, 16384],
            sleep_ms: [0, 1000],
        });
        assert_eq!(settings(&s), Ok(()));
    }

    #[test]
    fn credentials_and_listener_are_checked_before_switching() {
        use crate::core_client::dto::*;
        let mut value = Settings {
            mixed_enabled: false,
            ..Default::default()
        };
        let mut plan = Start::default();
        assert_eq!(listener(&value, &plan), Err(Issue::NoListener));
        plan.tun = true;
        assert!(listener(&value, &plan).is_ok());
        plan.system_proxy = true;
        assert_eq!(listener(&value, &plan), Err(Issue::NoListener));
        value.mixed_auth = Some(MixedAuth {
            username: Secret("bad:name".into()),
            password: Secret("demo".into()),
        });
        assert_eq!(settings(&value), Err(Issue::ProxyAuth));
        value.mixed_auth = None;
        value.ntp = Some(Ntp {
            server: "time.example.org".into(),
            port: 123,
            interval_secs: 59,
            via_proxy: false,
        });
        assert_eq!(settings(&value), Err(Issue::TimeServer));
    }

    #[test]
    fn system_resolver_must_not_depend_on_system_dns() {
        let mut dns = crate::core_client::dto::Dns {
            direct: "8.8.8.8".into(),
            ..Default::default()
        };
        assert_eq!(system_dns(&dns), Err(Issue::SystemDns));
        dns.listen_port = Some(53);
        assert!(system_dns(&dns).is_ok());
        for bad in [
            "local",
            "127.0.0.1",
            "tls://dns.example.org",
            "https://[::1]/dns-query",
        ] {
            dns.direct = bad.into();
            assert!(system_dns(&dns).is_err());
        }
    }

    #[test]
    fn network_settings_guard_reserved_addresses_and_conflicting_ports() {
        let mut s = crate::model::Settings::default();
        assert!(settings(&s).is_ok());
        s.tun.ipv4 = "192.168.1.0/24".into();
        assert_eq!(settings(&s), Err(Issue::Address));
        s.tun.ipv4 = "192.168.1.1/24".into();
        s.dns.listen_port = Some(s.mixed_port);
        assert_eq!(settings(&s), Err(Issue::Dns));
        s.dns.listen_port = None;
        s.dns.remote = "localhost".into();
        assert_eq!(settings(&s), Err(Issue::Dns));
    }

    #[test]
    fn form_boundaries() {
        assert_eq!(port("65535"), Ok(65535));
        for bad in ["0", "-1", "80/udp", "65536", ""] {
            assert_eq!(port(bad), Err(Issue::Port));
        }
        assert!(interval("29").is_err());
        assert_eq!(interval("30"), Ok(30));
        assert!(name("  ").is_err());
        assert!(name("a\nb").is_err());
        assert!(host("not-allowed-.org").is_err());
        assert!(host("a.b:c").is_err());
        assert_eq!(host("[2001:db8::1]").unwrap(), "2001:db8::1");
        assert_eq!(host("пример.рф").unwrap(), "xn--e1afmkfd.xn--p1ai");
        assert!(resolver("https://dns.example.org/dns-query").is_ok());
        assert!(resolver("tls://1.1.1.1:853").is_ok());
        assert!(resolver("ftp://127.0.0.1").is_err());
        for bad in [
            "file:///etc",
            "http://",
            "http://u:p@example.org",
            "https://e.org:0",
            "http://bad host",
        ] {
            assert!(web_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sites_obey_public_suffixes_and_never_keep_queries() {
        assert_eq!(
            site("https://www.shop.Example.co.uk/watch?q=private").unwrap(),
            "example.co.uk"
        );
        assert_eq!(site("demo.github.io").unwrap(), "demo.github.io");
        assert_eq!(site("192.0.2.99/24").unwrap(), "192.0.2.0/24");
        assert_eq!(site("https://[2001:db8::2]/").unwrap(), "2001:db8::2/128");
        assert_eq!(site("192.0.2.3").unwrap(), "192.0.2.3/32");
        for bad in [
            "co.uk",
            "file:///C:/",
            "localhost",
            "*.org",
            "192.0.2.1/45",
            "",
        ] {
            assert_eq!(site(bad), Err(Issue::Address), "{bad}");
        }
    }

    #[test]
    fn app_requires_full_path() {
        assert_eq!(
            application("C:/Program Files/Player/APP.EXE").unwrap(),
            r"C:\Program Files\Player\APP.EXE"
        );
        for bad in [
            "cmd.exe",
            "C:/a/bat.cmd",
            "C:/../cmd.exe",
            "C:/bin/*.exe",
            "C:/dir:ads/app.exe",
            "",
        ] {
            assert!(application(bad).is_err());
        }
    }
}
