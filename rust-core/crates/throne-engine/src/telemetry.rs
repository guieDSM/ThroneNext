use serde_json::Value;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::Instant,
};
use throne_model::*;

const MAX_ACTIVE: usize = 8192;
const MAX_CLOSED: usize = 256;

pub(crate) struct Tracker {
    tags: HashMap<String, Id>,
    aggregate: Option<Id>,
    pub stats: Stats,
    previous: Instant,
    active: Vec<Connection>,
    recent: VecDeque<Connection>,
}

fn field(v: &Value, n: usize) -> String {
    v.as_str()
        .and_then(|v| text(v, n).ok())
        .unwrap_or_default()
        .into()
}
fn connection(v: &Value) -> Option<Connection> {
    let id = text(v["id"].as_str()?, 128).ok()?.into();
    let m = &v["metadata"];
    let host = field(&m["host"], 253);
    let ip = field(&m["destinationIP"], 64);
    let dest = if ip.is_empty() {
        host.clone()
    } else if ip.contains(':') {
        format!("[{ip}]")
    } else {
        ip
    };
    let port = m["destinationPort"]
        .as_str()
        .and_then(|s| s.parse::<u16>().ok())
        .or_else(|| {
            m["destinationPort"]
                .as_u64()
                .and_then(|n| n.try_into().ok())
        });
    let destination = port.map_or_else(|| dest.clone(), |p| format!("{dest}:{p}"));
    let process = m
        .get("processPath")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| m.get("process").and_then(Value::as_str))
        .and_then(|s| s.rsplit(['\\', '/']).next())
        .and_then(|s| text(s, 512).ok())
        .unwrap_or_default()
        .to_owned();
    let chain = v["chains"]
        .as_array()
        .into_iter()
        .flatten()
        .take(32)
        .filter_map(|s| text(s.as_str()?, 128).ok().map(str::to_owned))
        .collect();
    Some(Connection {
        id,
        process,
        destination,
        network: field(&m["network"], 16),
        domain: host,
        chain,
        bytes: Bytes {
            up: v["upload"].as_u64()?,
            down: v["download"].as_u64()?,
        },
        closed_at: None,
    })
}
impl Tracker {
    pub fn new(tags: HashMap<String, Id>, aggregate: Option<Id>) -> Self {
        Self {
            tags,
            aggregate,
            stats: Stats::default(),
            previous: Instant::now(),
            active: Vec::new(),
            recent: VecDeque::new(),
        }
    }
    pub fn update(&mut self, data: Value) -> Result<Vec<(Subject, Bytes)>> {
        let totals = Bytes {
            up: data["uploadTotal"].as_u64().ok_or(Error::Network)?,
            down: data["downloadTotal"].as_u64().ok_or(Error::Network)?,
        };
        let rows = match data.get("connections") {
            Some(Value::Null) => &[][..],
            Some(Value::Array(arr)) if arr.len() <= MAX_ACTIVE => arr.as_slice(),
            Some(Value::Array(_)) => return Err(Error::LimitExceeded),
            _ => return Err(Error::Network),
        };
        let mut active = Vec::with_capacity(rows.len());
        let mut seen = HashSet::with_capacity(rows.len());
        let mut previous = self
            .active
            .iter()
            .map(|c| (c.id.as_str(), c.bytes))
            .collect::<HashMap<_, _>>();
        let mut by_subject: HashMap<Subject, Bytes> = HashMap::new();
        for raw in rows {
            let Some(c) = connection(raw) else {
                continue;
            };
            if !seen.insert(c.id.clone()) {
                continue;
            }
            let diff = c
                .bytes
                .delta(previous.remove(c.id.as_str()).unwrap_or_default());
            if diff.up != 0 || diff.down != 0 {
                if !c.process.is_empty() {
                    by_subject
                        .entry(Subject::App(c.process.clone()))
                        .or_default()
                        .add_bytes(diff);
                }
                let mut charged = Vec::new();
                for id in c.chain.iter().filter_map(|tag| self.tags.get(tag)) {
                    if self.aggregate != Some(*id) && !charged.contains(id) {
                        by_subject
                            .entry(Subject::Profile(*id))
                            .or_default()
                            .add_bytes(diff);
                        charged.push(*id);
                    }
                }
            }
            active.push(c);
        }
        let at = now();
        for mut closed in self.active.drain(..).filter(|c| !seen.contains(&c.id)) {
            closed.closed_at = Some(at);
            if self.recent.len() == MAX_CLOSED {
                self.recent.pop_back();
            }
            self.recent.push_front(closed);
        }
        self.active = active;
        let current = Instant::now();
        let usage = throne_sys::usage();
        self.stats = Stats {
            at,
            totals,
            delta: totals.delta(self.stats.totals),
            elapsed_ms: current.duration_since(self.previous).as_millis().max(1) as u64,
            connections: self.active.len() as u32,
            memory_bytes: data["memory"].as_u64(),
            core_memory_bytes: usage.map(|v| v.rss),
            core_cpu_micros: usage.map(|v| v.cpu_micros),
        };
        self.previous = current;
        if let Some(id) = self.aggregate
            && self.stats.delta != Bytes::default()
        {
            by_subject.insert(Subject::Profile(id), self.stats.delta);
        }
        Ok(by_subject.into_iter().collect())
    }
    pub fn page(&self, offset: u32, limit: u16) -> Result<Vec<Connection>> {
        if !(1..=500).contains(&limit) {
            return Err(Error::LimitExceeded);
        }
        Ok(self
            .active
            .iter()
            .chain(self.recent.iter())
            .skip(offset as usize)
            .take(limit.into())
            .cloned()
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn counters_handle_duplicate_ids_and_reset() {
        let mut t = Tracker::new(
            HashMap::from([("proxy".into(), 7), ("hop".into(), 7)]),
            None,
        );
        let row = |n| {
            json!({"id":"a","chains":["proxy","hop"],"upload":n,"download":42,
            "metadata":{"processPath":"C:\\apps\\Browser.exe","destinationIP":"::1","destinationPort":"80"}})
        };
        let snapshot =
            |n| json!({"uploadTotal":n,"downloadTotal":42,"connections":[row(n),row(n)]});
        let delta = t.update(snapshot(100)).unwrap();
        assert_eq!(delta.len(), 2);
        assert!(delta.contains(&(Subject::Profile(7), Bytes { up: 100, down: 42 })));
        assert!(delta.contains(&(
            Subject::App("Browser.exe".into()),
            Bytes { up: 100, down: 42 }
        )));
        assert_eq!(t.stats.connections, 1);
        assert!(t.update(snapshot(100)).unwrap().is_empty());
        t.update(snapshot(8)).unwrap();
        assert_eq!(t.stats.delta, Bytes { up: 8, down: 0 });
        t.update(json!({"uploadTotal":10,"downloadTotal":50,"connections":null}))
            .unwrap();
        assert_eq!(t.stats.connections, 0);
        let row = &t.page(0, 10).unwrap()[0];
        assert_eq!(row.destination, "[::1]:80");
        assert!(row.closed_at.is_some());
        assert!(t.page(0, 1000).is_err());
    }
}
