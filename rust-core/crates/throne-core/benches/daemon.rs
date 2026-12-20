//! End-to-end benchmarks using local, synthetic fixtures and the public IPC.
#![forbid(unsafe_code)]
use std::{
    path::Path,
    process::{Child, Command as Launch, Stdio},
    time::{Duration, Instant},
};
use throne_ipc::{
    Command, Frame, Reply, Request,
    model::{Secret, Stats},
    read, write,
};

const BINARY: &str = env!("CARGO_BIN_EXE_throne-core");

struct Client {
    child: Child,
    id: u64,
}
impl Client {
    fn start(base: &Path) -> (Self, Duration) {
        let time = Instant::now();
        let mut client = Self {
            child: Launch::new(BINARY)
                .arg("serve")
                .arg("--data-dir")
                .arg(base)
                .arg("--engine-dir")
                .arg(base)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
            id: 0,
        };
        assert!(matches!(
            client.send(Command::Hello {}),
            Reply::Hello { .. }
        ));
        (client, time.elapsed())
    }
    fn send(&mut self, command: Command) -> Reply {
        self.id += 1;
        write(
            self.child.stdin.as_mut().unwrap(),
            &Request::new(self.id, command),
        )
        .unwrap();
        match read(self.child.stdout.as_mut().unwrap()).unwrap() {
            Some(Frame::Response { id, result }) if id == self.id => result,
            Some(Frame::Error { code, .. }) => panic!("request failed with {code}"),
            _ => panic!("unexpected frame"),
        }
    }
    fn stats(&mut self) -> Stats {
        let Reply::Stats(stats) = self.send(Command::Stats {}) else {
            unreachable!()
        };
        stats
    }
    fn finish(mut self) {
        assert!(matches!(self.send(Command::Shutdown {}), Reply::Ok));
        assert!(self.child.wait().unwrap().success());
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
fn timing(name: &str, mut samples: Vec<Duration>) {
    samples.sort_unstable();
    println!(
        "{name} n={} median_us={} max_us={}",
        samples.len(),
        samples[samples.len() / 2].as_micros(),
        samples.last().unwrap().as_micros()
    );
}
fn main() {
    println!("binary_bytes={}", std::fs::metadata(BINARY).unwrap().len());
    let mut first = Vec::new();
    for _ in 0..7 {
        let dir = tempfile::tempdir().unwrap();
        let (client, time) = Client::start(dir.path());
        first.push(time);
        client.finish();
    }
    timing("new_catalog_hello", first);
    let dir = tempfile::tempdir().unwrap();
    let (mut client, _) = Client::start(dir.path());
    let before = client.stats();
    std::thread::sleep(Duration::from_secs(3));
    let after = client.stats();
    if let (Some(rss), Some(t0), Some(t1)) = (
        after.core_memory_bytes,
        before.core_cpu_micros,
        after.core_cpu_micros,
    ) {
        println!(
            "idle_rss_bytes={rss} cpu_us_per_3s={}",
            t1.saturating_sub(t0)
        );
    }
    let data = Secret(
        (0..1000)
            .map(|i| format!("socks://fixture:test@host-{i}.example:1080#Node-{i}\n"))
            .collect(),
    );
    for (name, replace) in [("import_1000", false), ("refresh_same_1000", true)] {
        let input = Command::Import {
            group_id: 1,
            data: data.clone(),
            replace,
        };
        let at = Instant::now();
        let Reply::Changes(diff) = client.send(input) else {
            unreachable!()
        };
        timing(name, vec![at.elapsed()]);
        assert_eq!(diff.added.len() + diff.unchanged as usize, 1000);
    }
    let mut times = Vec::new();
    for i in 0..100 {
        let at = Instant::now();
        let Reply::Profiles(list) = client.send(Command::Profiles {
            group_id: 1,
            offset: i % 10 * 100,
            limit: 100,
        }) else {
            unreachable!()
        };
        times.push(at.elapsed());
        assert_eq!(list.len(), 100);
    }
    timing("page_100", times);
    if let Some(rss) = client.stats().core_memory_bytes {
        println!("after_import_rss_bytes={rss}");
    }
    client.finish();
    let mut reopen = Vec::new();
    for _ in 0..7 {
        let (client, time) = Client::start(dir.path());
        reopen.push(time);
        client.finish();
    }
    timing("existing_1000_hello", reopen);
}
