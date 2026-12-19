//! Rebuild search keys on catalog changes. Scrolling only reads visible indices.
use crate::model::{Id, Profile};
use std::sync::Arc;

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
    source: Arc<Vec<Profile>>,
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

impl ProfileIndex {
    pub fn update(&mut self, source: &Arc<Vec<Profile>>, filter: &Filter) -> bool {
        if !Arc::ptr_eq(&self.source, source) {
            self.source = source.clone();
            self.keys = source
                .iter()
                .map(|p| {
                    format!(
                        "{}\n{}\n{}\n{}\n{}",
                        p.name, p.protocol, p.host, p.country, p.port
                    )
                    .to_lowercase()
                })
                .collect();
            self.by_id = source.iter().enumerate().map(|(i, p)| (p.id, i)).collect();
        } else if self.previous.as_ref() == Some(filter) {
            return false;
        }

        let terms: Vec<_> = filter
            .text
            .to_lowercase()
            .split_whitespace()
            .map(Term::parse)
            .collect();
        self.rows.clear();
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
