//! Synthetic records only. No application database or network access.
use super::dto::*;
use crate::routes::Target as Selector;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Clone)]
pub struct Records {
    pub groups: BTreeMap<Id, Group>,
    pub profiles: BTreeMap<Id, (Id, Profile)>,
    pub routes: BTreeMap<Id, Route>,
    pub updated: BTreeMap<Id, i64>,
    pub latency: BTreeMap<Id, i32>,
    pub traffic: BTreeMap<Id, u64>,
}

impl Records {
    pub fn history(&self, subject: &Subject, from: i64, until: i64) -> Vec<Bucket> {
        let weight = match subject {
            Subject::Profile(id) => self.traffic.get(id).copied().unwrap_or(0) / 10_000_000,
            Subject::App(name) => 15 + name.len() as u64 * 6,
        };
        if weight == 0 || until <= from {
            return vec![];
        }
        let step = (until - from) / 24;
        (0..24)
            .map(|i| Bucket {
                start: from + i * step,
                seconds: step as u32,
                bytes: Bytes {
                    down: ((i + 2) * 3746935 % 17534083) as u64 * weight / 100,
                    up: ((i + 3) * 134583 % 927010) as u64 * weight / 100,
                },
            })
            .collect()
    }

    pub fn new(empty: bool) -> Self {
        let mut data = Self {
            groups: BTreeMap::from([(
                1,
                Group {
                    name: "Local".into(),
                    ..Group::default()
                },
            )]),
            profiles: BTreeMap::new(),
            routes: BTreeMap::from([(
                1,
                Route {
                    name: "Default".into(),
                    ..Route::default()
                },
            )]),
            updated: BTreeMap::new(),
            latency: BTreeMap::new(),
            traffic: BTreeMap::new(),
        };
        if empty {
            return data;
        }
        for (id, name, host) in [
            (2, "North Sea", "north.example.org"),
            (3, "Baltic", "baltic.example.org"),
        ] {
            data.groups.insert(
                id,
                Group {
                    name: name.into(),
                    subscription: Some(Secret(format!("https://{host}/list"))),
                    ..Group::default()
                },
            );
            data.updated.insert(id, now() - id * 569);
        }
        for (id, (group, name, region, kind, port, latency)) in [
            (2, "Helsinki", "fi", Protocol::Vless, 443, 26),
            (2, "Stockholm", "se", Protocol::Trojan, 443, 38),
            (3, "Riga", "lv", Protocol::Shadowsocks, 8443, 34),
            (2, "Amsterdam", "nl", Protocol::Vmess, 443, 53),
            (2, "Frankfurt", "de", Protocol::Vless, 443, 45),
            (3, "Tallinn", "ee", Protocol::Hysteria2, 8443, 39),
            (1, "London", "gb", Protocol::Socks, 1080, 76),
            (3, "Vilnius", "lt", Protocol::Vless, 443, 21),
            (1, "Zürich", "ch", Protocol::Http, 8080, 58),
            (2, "Copenhagen", "dk", Protocol::Tuic, 443, -1),
            (1, "Montréal", "ca", Protocol::Vless, 443, 126),
            (1, "Osaka", "jp", Protocol::Trojan, 443, 207),
        ]
        .into_iter()
        .enumerate()
        {
            let id = id as i64 + 1;
            data.profiles.insert(
                id,
                (
                    group,
                    Profile {
                        name: name.into(),
                        kind,
                        settings: sample_settings(kind, region, port),
                    },
                ),
            );
            data.latency.insert(id, latency);
            data.traffic.insert(id, (15 - id as u64) * 87_349_921);
        }
        let direct = |v| {
            Selector::site(v)
                .ok()
                .map(|s| s.for_rule(Target::DIRECT, true))
        };
        let mut rules: Vec<Rule> = ["example.org", "192.168.0.0/16", "10.0.0.0/8"]
            .into_iter()
            .filter_map(direct)
            .collect();
        rules.extend([
            Selector::App(r"C:\Apps\Player\player.exe".into()).for_rule(Target::DIRECT, true),
            Rule {
                name: "ads.example.net".into(),
                domain_suffix: vec!["ads.example.net".into()],
                action: Action::Reject,
                kind: "custom".into(),
                ..Rule::default()
            },
        ]);
        data.routes.insert(
            1,
            Route {
                name: "Default".into(),
                rules,
                ..Route::default()
            },
        );
        data.routes.insert(
            2,
            Route {
                name: "Work".into(),
                rules: direct("172.16.0.0/12").into_iter().collect(),
                ..Route::default()
            },
        );
        data
    }

    pub fn info(&self, id: Id, group_id: Id, profile: &Profile) -> ProfileInfo {
        let server = profile.settings["server"].as_str().map(str::to_owned);
        let country = server
            .as_deref()
            .and_then(|s| s.strip_suffix(".example.org"))
            .filter(|s| s.len() == 2)
            .map(str::to_uppercase);
        ProfileInfo {
            id,
            group_id,
            name: profile.name.clone(),
            kind: profile.kind,
            port: profile.settings["server_port"]
                .as_u64()
                .and_then(|n| n.try_into().ok()),
            server,
            latency_ms: self.latency.get(&id).copied(),
            latency_at: 0,
            upload: 0,
            download: self.traffic.get(&id).copied().unwrap_or_default(),
            country,
            exit_ip: None,
            download_bps: None,
            upload_bps: None,
        }
    }
}

fn sample_settings(kind: Protocol, region: &str, port: u16) -> Value {
    let mut data =
        json!({"type":kind.as_str(),"server":format!("{region}.example.org"),"server_port":port});
    if matches!(kind, Protocol::Vless | Protocol::Vmess | Protocol::Tuic) {
        data["uuid"] = json!("00000000-0000-0000-0000-000000000001");
    }
    if matches!(
        kind,
        Protocol::Shadowsocks | Protocol::Tuic | Protocol::Hysteria2 | Protocol::Trojan
    ) {
        data["password"] = json!("demo");
    }
    if kind == Protocol::Shadowsocks {
        data["method"] = json!("aes-256-gcm");
    }
    data
}

pub fn import(data: &str) -> Result<Vec<Profile>> {
    let data = data.trim();
    if data.is_empty() || data.len() > MAX_DOCUMENT {
        return Err(Error::InvalidProfile);
    }
    let profiles = if data.starts_with(['[', '{']) {
        let raw = strict_json(data.as_bytes(), MAX_DOCUMENT)?;
        let items = match raw {
            Value::Array(v) => v,
            v => vec![v],
        };
        items
            .into_iter()
            .map(parse_json)
            .collect::<Result<Vec<_>>>()?
    } else {
        let raw = if data.contains("://") {
            data.to_owned()
        } else {
            String::from_utf8(decode64(data)?).map_err(|_| Error::InvalidProfile)?
        };
        raw.lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .map(parse_uri)
            .collect::<Result<Vec<_>>>()?
    };
    if profiles.is_empty() || profiles.len() > MAX_PROFILES {
        return Err(Error::InvalidProfile);
    }
    Ok(profiles)
}

fn parse_json(mut v: Value) -> Result<Profile> {
    if v.get("kind").is_some() {
        return serde_json::from_value(v).map_err(|_| Error::InvalidProfile);
    }
    let obj = v.as_object_mut().ok_or(Error::InvalidProfile)?;
    let kind = serde_json::from_value(obj.get("type").cloned().ok_or(Error::InvalidProfile)?)
        .map_err(|_| Error::InvalidProfile)?;
    let name = obj
        .remove("tag")
        .and_then(|v| v.as_str().map(str::to_owned))
        .or_else(|| obj.get("server")?.as_str().map(str::to_owned))
        .ok_or(Error::InvalidProfile)?;
    Ok(Profile {
        name,
        kind,
        settings: v,
    })
}

fn parse_uri(raw: &str) -> Result<Profile> {
    if let Some(encoded) = crate::routes::strip_scheme(raw, "throne://add/") {
        return parse_json(strict_json(&decode64(encoded)?, MAX_PROFILE)?);
    }
    let url = url::Url::parse(raw).map_err(|_| Error::InvalidProfile)?;
    let kind = match url.scheme() {
        "ss" => Protocol::Shadowsocks,
        "hy2" => Protocol::Hysteria2,
        "https" => Protocol::Http,
        "socks5" => Protocol::Socks,
        other => serde_json::from_value(json!(other)).map_err(|_| Error::InvalidProfile)?,
    };
    let server = host(url.host_str().ok_or(Error::InvalidProfile)?)?;
    let name = url
        .fragment()
        .filter(|v| !v.is_empty())
        .unwrap_or(&server)
        .to_owned();
    let mut settings = json!({"type":kind.as_str(),"server":server,"server_port":url.port_or_known_default().unwrap_or(443)});
    if !url.username().is_empty() {
        let key = match kind {
            Protocol::Vless | Protocol::Vmess | Protocol::Tuic => "uuid",
            Protocol::Socks | Protocol::Http | Protocol::Ssh => "username",
            _ => "password",
        };
        settings[key] = json!(url.username());
    }
    if let Some(password) = url.password() {
        settings["password"] = json!(password);
    }
    Ok(Profile {
        name,
        kind,
        settings,
    })
}

pub fn connections() -> Vec<Connection> {
    [
        ("browser.exe", "cdn.example.org", "direct", "tcp"),
        ("reader.exe", "books.example.net", "proxy", "tcp"),
        ("browser.exe", "video.example.com", "proxy", "udp"),
        ("sync.exe", "files.example.net", "proxy", "tcp"),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (process, dest, out, net))| Connection {
        closed_at: (i == 3).then(|| now() - 15),
        id: i.to_string(),
        network: net.into(),
        destination: format!("192.0.2.{}:443", i + 1),
        domain: dest.into(),
        process: process.into(),
        chain: vec![out.into()],
        bytes: Bytes {
            up: 52719 * (i as u64 + 1),
            down: 492304 * (i as u64 + 3),
        },
    })
    .collect()
}

pub fn sources(link: &str) -> Result<Vec<super::Source>> {
    use crate::routes::strip_scheme;
    let (route, path) = if let Some(encoded) = strip_scheme(link, "throne://remoteroute/") {
        (true, encoded)
    } else if let Some(encoded) = strip_scheme(link, "throne://addsub/") {
        (false, encoded)
    } else {
        return Err(Error::InvalidUrl);
    };
    let raw = Secret(String::from_utf8(decode64(path)?).map_err(|_| Error::InvalidInput)?);
    let mut sources: Vec<super::Source> = Vec::new();
    for line in raw.0.lines() {
        if sources.len() >= if route { 32 } else { 1 } {
            return Err(Error::LimitExceeded);
        }
        let (src, fragment) = line.split_once('#').unwrap_or((line, ""));
        let url = remote_url(src)?;
        let name = if fragment.is_empty() {
            url.host_str().ok_or(Error::InvalidUrl)?.to_owned()
        } else {
            percent_encoding::percent_decode_str(fragment)
                .decode_utf8()
                .map_err(|_| Error::InvalidInput)?
                .into_owned()
        };
        text(&name, 256)?;
        if sources.iter().all(|entry| entry.url.0 != url.as_str()) {
            sources.push(super::Source {
                url: Secret(url.into()),
                name,
                route,
            });
        }
    }
    if sources.is_empty() {
        return Err(Error::InvalidUrl);
    }
    Ok(sources)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remote_sources_are_checked_before_any_mutation() {
        let link = |text: &str| format!("throne://remoteroute/{}", encode64(text.as_bytes()));
        let items = sources(&link(
            "https://example.org/a#Work%20VPN\nhttps://example.com/b",
        ))
        .unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name, "Work VPN");
        assert_eq!(items[0].url.0, "https://example.org/a");
        assert!(sources(&link("https://example.com\nhttp://example.org")).is_err());
    }
}
