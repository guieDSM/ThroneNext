//! Local release microbenchmarks for the actual view models. Deliberately
//! exclude data generation, drawing, disk and IPC. Only synthetic data.
use std::{hint::black_box, sync::Arc, time::Instant};
use throne_ui::{
    journal::{Journal, LogFilter},
    model::{Entry, Level, Profile},
    search::{Filter, ProfileIndex, Sort},
};

fn measure(name: &str, iterations: usize, mut action: impl FnMut(usize)) {
    for n in 0..6 {
        action(n)
    }
    let mut times = Vec::with_capacity(iterations);
    for n in 0..iterations {
        let then = Instant::now();
        action(n);
        times.push(then.elapsed());
    }
    times.sort_unstable();
    println!(
        "{name:<38}  p50 {:8.3} ms  p95 {:8.3} ms",
        times[iterations / 2].as_secs_f64() * 1000.,
        times[iterations * 95 / 100].as_secs_f64() * 1000.
    );
}

fn main() {
    let entries: Arc<Vec<Profile>> = Arc::new(
        (0..10_000)
            .map(|id| Profile {
                id,
                group: id / 1000,
                name: format!("Сервер #{id}"),
                country: if id % 3 == 0 { "NL" } else { "DE" }.into(),
                protocol: if id % 2 == 0 { "VLESS" } else { "SOCKS" }.into(),
                host: format!("edge{id}.example.org"),
                port: if id % 2 == 0 { 443 } else { 1080 },
                latency: Some(((id * 107) % 524) as u32),
                unavailable: id % 31 == 0,
                favorite: id % 10 == 0,
                traffic: id as u64 * 123,
            })
            .collect(),
    );
    let mut index = ProfileIndex::default();
    let mut filter = Filter::default();
    measure("10k profiles, new index", 60, |_| {
        let mut fresh = ProfileIndex::default();
        fresh.update(black_box(&entries), black_box(&filter));
        black_box(fresh);
    });
    measure("10k profiles, changed query", 100, |n| {
        filter.text = ["сервер DE vless port:443", "edge9 port:80-1080"][n % 2].into();
        black_box(index.update(&entries, &filter));
    });
    filter.text.clear();
    measure("10k profiles, changed sort", 100, |n| {
        filter.sort = [Sort::Latency, Sort::Name][n % 2];
        black_box(index.update(&entries, &filter));
    });
    measure("10k profiles, 1000 cache hits", 100, |_| {
        for _ in 0..1000 {
            assert!(!index.update(black_box(&entries), black_box(&filter)));
        }
    });
    let mut journal = Journal::new(10_000);
    let mut logs = LogFilter::default();
    let line = |n: usize| Entry {
        time: n as i64,
        level: Level::Info,
        message: format!("Подключение установлено. Сервер {n}"),
    };
    for n in 0..10_000 {
        journal.push(line(n))
    }
    measure("10k log lines, changed filter", 100, |n| {
        logs.text = ["сервер 90", "подключение"][n % 2].into();
        journal.filter(black_box(&logs));
        black_box(journal.len());
    });
    measure("10k log lines, 100 new entries", 100, |n| {
        for i in 0..100 {
            journal.push(line(n * 100 + i))
        }
        black_box(journal.len());
    });
}
