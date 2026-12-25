//! A bounded ring with stable sequence numbers. Evicting a line never shifts
//! indices for all the remaining matches, even when the filter is active.
use crate::model::{Entry, Level};
use std::collections::VecDeque;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct LogFilter {
    pub text: String,
    pub exclude: String,
    pub regex: bool,
    pub level: Option<Level>,
}

#[derive(Clone)]
enum Query {
    Plain(String, String),
    Pattern(Option<regex::Regex>, Option<regex::Regex>),
    Invalid,
}

impl Query {
    fn compile(filter: &LogFilter) -> Self {
        let text = filter.text.trim();
        let exclude = filter.exclude.trim();
        if filter.regex && !(text.is_empty() && exclude.is_empty()) {
            use crate::validation::name_filter;
            match (name_filter(text), name_filter(exclude)) {
                (Ok(a), Ok(b)) => Self::Pattern(a, b),
                _ => Self::Invalid,
            }
        } else {
            Self::Plain(text.to_lowercase(), exclude.to_lowercase())
        }
    }

    fn matches(&self, message: &str) -> bool {
        match self {
            Self::Invalid => false,
            Self::Pattern(text, exclude) => {
                text.as_ref().is_none_or(|r| r.is_match(message))
                    && exclude.as_ref().is_none_or(|r| !r.is_match(message))
            }
            Self::Plain(text, exclude) if text.is_empty() && exclude.is_empty() => true,
            Self::Plain(text, exclude) => {
                let message = message.to_lowercase();
                message.contains(text) && (exclude.is_empty() || !message.contains(exclude))
            }
        }
    }
}

#[derive(Clone)]
pub struct Journal {
    limit: usize,
    start: u64,
    lines: VecDeque<Entry>,
    visible: VecDeque<u64>,
    query: Query,
    level: Option<Level>,
}

const MAX_LOG_LIMIT: usize = 10_000;

impl Journal {
    pub fn new(limit: usize) -> Self {
        Self {
            limit: limit.clamp(1, MAX_LOG_LIMIT),
            start: 0,
            lines: VecDeque::new(),
            visible: VecDeque::new(),
            query: Query::compile(&LogFilter::default()),
            level: None,
        }
    }

    pub fn push(&mut self, mut entry: Entry) {
        entry.message = scrub(&entry.message);
        if self.level.is_none_or(|l| l == entry.level) && self.query.matches(&entry.message) {
            self.visible.push_back(self.start + self.lines.len() as u64);
        }
        self.lines.push_back(entry);
        self.trim();
    }

    pub fn set_limit(&mut self, count: usize) {
        self.limit = count.clamp(1, MAX_LOG_LIMIT);
        self.trim();
    }

    fn trim(&mut self) {
        while self.lines.len() > self.limit {
            if self.visible.front() == Some(&self.start) {
                self.visible.pop_front();
            }
            self.lines.pop_front();
            self.start += 1;
        }
    }

    pub fn filter(&mut self, filter: &LogFilter) {
        self.query = Query::compile(filter);
        self.level = filter.level;
        self.visible.clear();
        self.visible.extend(
            self.lines
                .iter()
                .enumerate()
                .filter(|(_, e)| {
                    self.level.is_none_or(|l| l == e.level) && self.query.matches(&e.message)
                })
                .map(|(i, _)| self.start + i as u64),
        );
    }

    pub fn invalid_pattern(&self) -> bool {
        matches!(self.query, Query::Invalid)
    }

    pub fn clear(&mut self) {
        self.start += self.lines.len() as u64;
        self.lines.clear();
        self.visible.clear();
    }

    pub fn len(&self) -> usize {
        self.visible.len()
    }
    pub fn is_empty(&self) -> bool {
        self.visible.is_empty()
    }
    pub fn total(&self) -> usize {
        self.lines.len()
    }
    pub fn get(&self, row: usize) -> Option<&Entry> {
        let seq = self.visible.get(row)?;
        self.lines.get((*seq - self.start) as usize)
    }

    pub fn export(&self) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        for row in 0..self.len() {
            if let Some(e) = self.get(row) {
                let _ = writeln!(out, "{}\t{:?}\t{}", e.time, e.level, e.message);
            }
        }
        out
    }
}

/// Additional defense for diagnostics. The producer is still responsible for
/// excluding confidential fields; the UI cannot recognize arbitrary secrets.
fn is_uuid_token(s: &str) -> bool {
    let trimmed = s.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
    let bytes = trimmed.as_bytes();
    bytes.len() == 36
        && [8usize, 13, 18, 23].iter().all(|&i| bytes[i] == b'-')
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| [8, 13, 18, 23].contains(&i) || b.is_ascii_hexdigit())
}

fn scrub(text: &str) -> String {
    let text = &text[..text.floor_char_boundary(4096.min(text.len()))];
    let lower = text.to_ascii_lowercase();
    if [
        "authorization",
        "proxy-authorization",
        "password",
        "passwd",
        "passphrase",
        "pass=",
        "pwd=",
        "private_key",
        "private-key",
        "private key",
        "privatekey",
        "api_key",
        "api-key",
        "apikey",
        "x-api-key",
        "preshared",
        "pre-shared",
        "pre_shared",
        "psk=",
        "psk:",
        "cookie",
        "set-cookie",
        "session=",
        "otpauth",
        "otp=",
        "otp:",
        "totp",
        "hotp",
        "secret",
        "token",
        "hwid",
        "bearer ",
        "bearer\t",
        "bearer:",
        "bearer=",
        "credential",
        "uuid",
    ]
    .iter()
    .any(|key| lower.contains(key))
    {
        return "[...]".into();
    }
    text.split_whitespace()
        .map(|s| {
            let clean: String = s.chars().filter(|c| !c.is_control()).collect();
            if clean.contains("://") || clean.contains('@') || is_uuid_token(&clean) {
                "[...]".to_owned()
            } else {
                clean
            }
        })
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn regex_filter_is_applied_to_old_and_new_entries_and_never_leaks_on_error() {
        let mut log = Journal::new(8);
        let line = |text: &str| Entry {
            message: text.into(),
            level: Level::Warn,
            time: 1,
        };
        log.push(line("Core offline"));
        log.filter(&LogFilter {
            text: "^(core|сеть)".into(),
            exclude: "busy$".into(),
            regex: true,
            ..Default::default()
        });
        log.push(line("Сеть выключена"));
        log.push(line("core BUSY"));
        log.push(line("token=abc"));
        assert_eq!(log.len(), 2);
        log.filter(&LogFilter {
            text: "[".into(),
            regex: true,
            ..Default::default()
        });
        assert!(log.invalid_pattern());
        assert!(log.export().is_empty());
        log.filter(&LogFilter::default());
        assert!(!log.invalid_pattern());
        assert_eq!(log.get(3).unwrap().message, "[...]");
    }
    #[test]
    fn eviction_filter_and_redaction() {
        let mut log = Journal::new(3);
        for msg in ["запрос", "Запрос 2", "Другое"] {
            log.push(Entry {
                time: 5,
                level: Level::Info,
                message: msg.into(),
            });
        }
        log.filter(&LogFilter {
            text: "ЗАПРОС".into(),
            ..LogFilter::default()
        });
        assert_eq!(log.len(), 2);
        log.push(Entry {
            time: 8,
            level: Level::Warn,
            message: "open https://example.org/private".into(),
        });
        assert_eq!(log.len(), 1);
        assert_eq!(log.get(0).unwrap().message, "Запрос 2");
        log.filter(&LogFilter {
            level: Some(Level::Warn),
            ..LogFilter::default()
        });
        assert_eq!(log.len(), 1);
        assert!(!log.export().contains("private"));
        log.set_limit(1);
        log.push(Entry {
            time: 9,
            level: Level::Warn,
            message: "password = sensitive".into(),
        });
        assert_eq!(log.total(), 1);
        assert!(!log.export().contains("sensitive"));
        log.clear();
        assert!(log.is_empty());
    }

    #[test]
    fn redacts_extended_secret_markers_and_raw_uuids() {
        for raw in [
            "private-key=abc",
            "PrivateKey=WGPrivKeyValue",
            "PresharedKey=WGPreSharedVal",
            "pre-shared=wgpsk1",
            "psk:deadbeef",
            "passphrase: demo",
            "passwd=hunter2",
            "pwd=secretval",
            "api_key=123",
            "cookie: sid=xyz",
            "Set-Cookie: sid=xyz",
            "Authorization: Bearer tok123",
            "bearer:tok456",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP",
            "otp=654321",
            "totp=111222",
            "vless://id@host:443#srv",
            "vmess://eyJhIjoiMSJ9",
            "trojan://pw@host:443",
            "ss://YWVzOjEyMw==@host:8388",
            "ssr://aG9zdDox",
            "hysteria2://pw@host:443",
            "tuic://id:pw@host:443",
            "wireguard://pk@host:51820",
            "ssh://user:pw@host:22",
            "http://user:pw@proxy:8080",
            "id 550e8400-e29b-41d4-a716-446655440000",
        ] {
            let out = scrub(raw);
            if raw == "id 550e8400-e29b-41d4-a716-446655440000" {
                assert_eq!(out, "id [...]");
            } else {
                assert_eq!(
                    out, "[...]",
                    "leaked or missed redaction in {raw:?} -> {out:?}"
                );
            }
        }
        assert_eq!(
            scrub("Подключение\x1b[31m установлено"),
            "Подключение[31m установлено"
        );
        assert_eq!(scrub("Подключение установлено"), "Подключение установлено");
        let mut bounded = Journal::new(usize::MAX);
        assert_eq!(bounded.limit, MAX_LOG_LIMIT);
        bounded.set_limit(usize::MAX);
        assert_eq!(bounded.limit, MAX_LOG_LIMIT);
    }
}
