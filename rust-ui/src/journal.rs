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

    fn matches(&self, message: &str, lower: &str) -> bool {
        match self {
            Self::Invalid => false,
            Self::Pattern(text, exclude) => {
                text.as_ref().is_none_or(|r| r.is_match(message))
                    && exclude.as_ref().is_none_or(|r| !r.is_match(message))
            }
            Self::Plain(text, exclude) if text.is_empty() && exclude.is_empty() => true,
            Self::Plain(text, exclude) => {
                lower.contains(text) && (exclude.is_empty() || !lower.contains(exclude))
            }
        }
    }
}

fn to_lowercase_string(src: &str) -> String {
    if src.is_ascii() {
        src.to_ascii_lowercase()
    } else {
        let mut out = String::with_capacity(src.len());
        for c in src.chars() {
            match c {
                'A'..='Z' => out.push((c as u8 + 32) as char),
                '\u{0410}'..='\u{042f}' => {
                    if let Some(lc) = char::from_u32(c as u32 + 0x20) {
                        out.push(lc);
                    }
                }
                '\u{0401}' => out.push('\u{0451}'),
                _ if c.is_ascii() => out.push(c),
                _ => out.extend(c.to_lowercase()),
            }
        }
        out
    }
}

#[derive(Clone)]
pub struct Journal {
    limit: usize,
    start: u64,
    lines: VecDeque<Entry>,
    lower: VecDeque<String>,
    visible: VecDeque<u64>,
    query: Query,
    level: Option<Level>,
    scratch: String,
    cleaned: String,
}

const MAX_LOG_LIMIT: usize = 10_000;

impl Journal {
    pub fn new(limit: usize) -> Self {
        Self {
            limit: limit.clamp(1, MAX_LOG_LIMIT),
            start: 0,
            lines: VecDeque::new(),
            lower: VecDeque::new(),
            visible: VecDeque::new(),
            query: Query::compile(&LogFilter::default()),
            level: None,
            scratch: String::new(),
            cleaned: String::new(),
        }
    }

    pub fn push(&mut self, mut entry: Entry) {
        entry.message = scrub_with_scratch(&entry.message, &mut self.cleaned, &mut self.scratch);
        let lower = to_lowercase_string(&entry.message);
        if self.level.is_none_or(|l| l == entry.level) && self.query.matches(&entry.message, &lower)
        {
            self.visible.push_back(self.start + self.lines.len() as u64);
        }
        self.lines.push_back(entry);
        self.lower.push_back(lower);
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
            self.lower.pop_front();
            self.start += 1;
        }
    }

    pub fn filter(&mut self, filter: &LogFilter) {
        self.query = Query::compile(filter);
        self.level = filter.level;
        self.visible.clear();
        let query = &self.query;
        let level = self.level;
        self.visible.extend(
            self.lines
                .iter()
                .zip(self.lower.iter())
                .enumerate()
                .filter(|(_, (e, lower))| {
                    level.is_none_or(|l| l == e.level) && query.matches(&e.message, lower)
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
        self.lower.clear();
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

const SECRET_MARKERS: &[&str] = &[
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
];

fn strip_ansi_and_spoofing(text: &str, out: &mut String) {
    out.clear();
    out.reserve(text.len());
    let mut chars = text.chars().peekable();
    let mut pending_space = false;
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    // ANSI CSI: ESC [ <params 0x30-0x3f>* <intermediates 0x20-0x2f>* <final 0x40-0x7e>
                    chars.next();
                    while let Some(&nc) = chars.peek() {
                        chars.next();
                        if ('@'..='~').contains(&nc) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    // OSC / DCS / SOS / PM / APC terminated by BEL or ST (ESC \)
                    chars.next();
                    while let Some(nc) = chars.next() {
                        if nc == '\x07' {
                            break;
                        }
                        if nc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some('(' | ')' | '*' | '+' | '#') => {
                    chars.next();
                    chars.next();
                }
                Some('@'..='Z' | '\\'..='_') => {
                    chars.next();
                }
                _ => {}
            }
            continue;
        }
        if c == '\u{009b}' {
            // 8-bit C1 CSI introducer
            while let Some(&nc) = chars.peek() {
                chars.next();
                if ('@'..='~').contains(&nc) {
                    break;
                }
            }
            continue;
        }
        if c.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if c.is_control() || crate::validation::is_bidi(c) || crate::validation::is_zero_width(c) {
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(c);
    }
}

fn contains_secret_marker(cleaned: &str, scratch: &mut String) -> bool {
    scratch.clear();
    scratch.push_str(cleaned);
    scratch.make_ascii_lowercase();
    SECRET_MARKERS.iter().any(|key| scratch.contains(key))
}

fn scrub_with_scratch(text: &str, cleaned: &mut String, scratch: &mut String) -> String {
    let text = &text[..text.floor_char_boundary(4096.min(text.len()))];
    strip_ansi_and_spoofing(text, cleaned);
    if contains_secret_marker(cleaned, scratch) {
        return "[...]".into();
    }
    let mut out = String::with_capacity(cleaned.len());
    for token in cleaned.split(' ').filter(|s| !s.is_empty()) {
        if !out.is_empty() {
            out.push(' ');
        }
        if token.contains("://") || token.contains('@') || is_uuid_token(token) {
            out.push_str("[...]");
        } else {
            out.push_str(token);
        }
    }
    out
}

#[cfg(test)]
fn scrub(text: &str) -> String {
    let mut cleaned = String::new();
    let mut scratch = String::new();
    scrub_with_scratch(text, &mut cleaned, &mut scratch)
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
            "Подключение установлено"
        );
        assert_eq!(scrub("title\x1b]0;spoofed\x07ok\u{009b}32m!"), "titleok!");
        assert_eq!(
            scrub("a\u{202a}b\u{202e}c\u{2066}d\u{2069}e\u{200e}f\u{200f}g\u{061c}h"),
            "abcdefgh"
        );
        assert_eq!(scrub("pass\u{200b}word=secret"), "[...]");
        assert_eq!(scrub("to\x00ken=abc"), "[...]");
        assert_eq!(scrub("sec\x1b[31mret=xyz"), "[...]");
        assert_eq!(scrub("line1\r\nline2\x07"), "line1 line2");
        assert_eq!(scrub("Подключение установлено"), "Подключение установлено");
        let mut bounded = Journal::new(usize::MAX);
        assert_eq!(bounded.limit, MAX_LOG_LIMIT);
        bounded.set_limit(usize::MAX);
        assert_eq!(bounded.limit, MAX_LOG_LIMIT);
    }
}
