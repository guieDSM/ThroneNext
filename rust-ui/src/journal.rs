//! A bounded ring with stable sequence numbers. Evicting a line never shifts
//! indices for all the remaining matches, even when the filter is active.
use crate::model::{Entry, Level};
use std::collections::VecDeque;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct LogFilter {
    pub text: String,
    pub exclude: String,
    pub level: Option<Level>,
}

impl LogFilter {
    fn matches(&self, entry: &Entry) -> bool {
        if self.level.is_some_and(|level| level != entry.level) {
            return false;
        }
        if self.text.is_empty() && self.exclude.is_empty() {
            return true;
        }
        let text = entry.message.to_lowercase();
        text.contains(&self.text) && (self.exclude.is_empty() || !text.contains(&self.exclude))
    }
}

#[derive(Clone)]
pub struct Journal {
    limit: usize,
    start: u64,
    lines: VecDeque<Entry>,
    visible: VecDeque<u64>,
    filter: LogFilter,
}

impl Journal {
    pub fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            start: 0,
            lines: VecDeque::new(),
            visible: VecDeque::new(),
            filter: LogFilter::default(),
        }
    }

    pub fn push(&mut self, mut entry: Entry) {
        entry.message = scrub(&entry.message);
        if self.filter.matches(&entry) {
            self.visible.push_back(self.start + self.lines.len() as u64);
        }
        self.lines.push_back(entry);
        self.trim();
    }

    pub fn set_limit(&mut self, count: usize) {
        self.limit = count.max(1);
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
        self.filter = LogFilter {
            text: filter.text.trim().to_lowercase(),
            exclude: filter.exclude.trim().to_lowercase(),
            level: filter.level,
        };
        self.visible.clear();
        self.visible.extend(
            self.lines
                .iter()
                .enumerate()
                .filter(|(_, e)| self.filter.matches(e))
                .map(|(i, _)| self.start + i as u64),
        );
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
fn scrub(text: &str) -> String {
    let text = &text[..text.floor_char_boundary(4096.min(text.len()))];
    let lower = text.to_ascii_lowercase();
    if [
        "authorization",
        "password",
        "private_key",
        "private key",
        "secret",
        "token",
        "hwid",
        "bearer ",
        "uuid",
    ]
    .iter()
    .any(|key| lower.contains(key))
    {
        return "[...]".into();
    }
    text.split_whitespace()
        .map(|s| {
            if s.contains("://") || s.contains('@') {
                "[...]"
            } else {
                s
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
