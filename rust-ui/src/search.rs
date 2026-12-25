//! Rebuild search keys on catalog changes. Scrolling only reads visible indices.
use crate::model::{Id, Profile};
use std::sync::{Arc, Weak};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Sort {
    #[default]
    Original,
    Name,
    Latency,
    Traffic,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub text: String,
    pub group: Option<Id>,
    pub favorites: bool,
    pub sort: Sort,
}

#[derive(Default)]
pub struct ProfileIndex {
    source: Weak<Vec<Profile>>,
    keys: Vec<String>,
    by_id: std::collections::HashMap<Id, usize>,
    previous: Option<Filter>,
    pub rows: Vec<usize>,
}

enum Term {
    Contains(String),
    Port(u16, u16),
    Invalid,
}

impl Term {
    fn parse(text: &str) -> Self {
        let Some(raw) = text.strip_prefix("port:") else {
            return Self::Contains(text.to_owned());
        };
        if let Some((low, high)) = raw.split_once([':', '-']) {
            let low = if low.is_empty() { Ok(1) } else { low.parse() };
            let high = if high.is_empty() {
                Ok(u16::MAX)
            } else {
                high.parse()
            };
            if let (Ok(l), Ok(h)) = (low, high) {
                return Self::Port(l, h);
            }
        } else if let Ok(p) = raw.parse() {
            return Self::Port(p, p);
        }
        Self::Invalid
    }

    fn matches(&self, key: &str, port: u16) -> bool {
        match self {
            Self::Contains(s) => key.contains(s),
            Self::Port(l, h) => (*l..=*h).contains(&port),
            Self::Invalid => false,
        }
    }
}

fn push_lower(dst: &mut String, src: &str) {
    if src.is_ascii() {
        let start = dst.len();
        dst.push_str(src);
        dst[start..].make_ascii_lowercase();
    } else {
        for c in src.chars() {
            for lc in c.to_lowercase() {
                dst.push(lc);
            }
        }
    }
}

fn push_u16(dst: &mut String, mut value: u16) {
    let mut buf = [0u8; 5];
    let mut i = buf.len();
    if value == 0 {
        dst.push('0');
        return;
    }
    while value > 0 {
        i -= 1;
        buf[i] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    if let Ok(s) = std::str::from_utf8(&buf[i..]) {
        dst.push_str(s);
    }
}

impl ProfileIndex {
    pub fn update(&mut self, source: &Arc<Vec<Profile>>, filter: &Filter) -> bool {
        // Never force a full catalog clone when the user stars a single row.
        if !self.source.ptr_eq(&Arc::downgrade(source)) {
            self.source = Arc::downgrade(source);
            self.keys.clear();
            self.keys.reserve(source.len());
            for p in source.iter() {
                let mut key = String::with_capacity(
                    p.name.len() + p.protocol.len() + p.host.len() + p.country.len() + 10,
                );
                push_lower(&mut key, &p.name);
                key.push('\n');
                push_lower(&mut key, &p.protocol);
                key.push('\n');
                push_lower(&mut key, &p.host);
                key.push('\n');
                push_lower(&mut key, &p.country);
                key.push('\n');
                push_u16(&mut key, p.port);
                self.keys.push(key);
            }
        } else if self.previous.as_ref() == Some(filter) {
            return false;
        }

        let lower_query = filter.text.to_lowercase();
        let terms: Vec<_> = lower_query.split_whitespace().map(Term::parse).collect();
        self.rows.clear();
        self.rows.reserve(source.len());
        self.rows.extend(
            source
                .iter()
                .enumerate()
                .filter(|(i, p)| {
                    (!filter.favorites || p.favorite)
                        && filter.group.is_none_or(|id| id == p.group)
                        && terms.iter().all(|t| t.matches(&self.keys[*i], p.port))
                })
                .map(|(i, _)| i),
        );
        self.by_id.clear();
        self.by_id.reserve(self.rows.len());
        self.by_id
            .extend(self.rows.iter().map(|&i| (source[i].id, i)));
        match filter.sort {
            Sort::Original => {}
            Sort::Name => self.rows.sort_by(|a, b| self.keys[*a].cmp(&self.keys[*b])),
            Sort::Latency => self.rows.sort_by_key(|i| {
                (
                    source[*i].unavailable,
                    source[*i].latency.unwrap_or(u32::MAX),
                )
            }),
            Sort::Traffic => self
                .rows
                .sort_by_key(|i| std::cmp::Reverse(source[*i].traffic)),
        }
        self.previous = Some(filter.clone());
        true
    }

    pub fn position(&self, id: Id) -> Option<usize> {
        self.by_id.get(&id).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data() -> Arc<Vec<Profile>> {
        Arc::new(
            (1..=3)
                .map(|n| Profile {
                    id: n,
                    group: if n == 1 { 1 } else { 2 },
                    name: format!("Варшава {n}"),
                    country: "PL".into(),
                    protocol: "VLESS".into(),
                    host: format!("pl{n}.example.org"),
                    port: if n == 1 { 80 } else { 443 },
                    favorite: n == 3,
                    traffic: 0,
                    latency: if n == 3 { None } else { Some(45 - n as u32) },
                    unavailable: false,
                })
                .collect(),
        )
    }

    #[test]
    fn large_catalog_stays_cached_until_a_mutation() {
        let template = &data()[0];
        let mut source = Arc::new(
            (0..20_000)
                .map(|id| Profile {
                    id,
                    name: format!("Сервер {id}"),
                    favorite: false,
                    ..template.clone()
                })
                .collect::<Vec<_>>(),
        );
        let mut index = ProfileIndex::default();
        let filter = Filter {
            text: "сервер 19999".into(),
            ..Default::default()
        };
        assert!(index.update(&source, &filter));
        assert_eq!(index.rows, [19999]);
        assert_eq!(index.position(2), None);
        assert_eq!(Arc::strong_count(&source), 1);
        for _ in 0..120 {
            assert!(!index.update(&source, &filter));
        }
        Arc::make_mut(&mut source).truncate(1);
        assert!(index.update(&source, &filter));
        assert!(index.rows.is_empty());
    }

    #[test]
    fn case_insensitive_combined_query_and_group() {
        let source = data();
        let mut index = ProfileIndex::default();
        for (text, rows) in [
            ("ВАРШАВА pl vless port:443", vec![1, 2]),
            ("port:1:100", vec![0]),
            ("port::443", vec![0, 1, 2]),
            ("port:bad", vec![]),
            ("PL2.exa", vec![1]),
            ("port:81-", vec![1, 2]),
        ] {
            let filter = Filter {
                text: text.into(),
                ..Filter::default()
            };
            assert!(index.update(&source, &filter));
            assert_eq!(index.rows, rows);
            assert!(!index.update(&source, &filter));
        }
        let mut filter = Filter {
            group: Some(2),
            favorites: true,
            ..Filter::default()
        };
        index.update(&source, &filter);
        assert_eq!(index.rows, vec![2]);
        filter.group = None;
        filter.favorites = false;
        filter.sort = Sort::Latency;
        index.update(&source, &filter);
        assert_eq!(index.rows, vec![1, 0, 2]);
        assert_eq!(index.position(2), Some(1));
    }
}
