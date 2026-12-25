//! Deterministic loopback-only end-to-end tests exercising the real `throne-core`
//! daemon over IPC v1 together with real `sing-box` and `xray` engine binaries.
//!
//! No external internet access is required and no host OS proxy, DNS, or TUN
//! settings are modified. Enable by setting `THRONE_TEST_ENGINES` to an absolute
//! directory containing `sing-box` and `xray` executables and running with
//! `--ignored`.

use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command as Program, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, Receiver},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use throne_ipc::{self as ipc, Command as C, Event, Frame, Reply, Request, Topic, model::*};

const EXE: &str = env!("CARGO_BIN_EXE_throne-core");

fn engine_dir() -> PathBuf {
    let dir = PathBuf::from(
        std::env::var_os("THRONE_TEST_ENGINES")
            .expect("set THRONE_TEST_ENGINES to an absolute directory with sing-box and xray"),
    );
    assert!(dir.is_absolute(), "THRONE_TEST_ENGINES must be absolute");
    dir
}

// IPC harness for talking to real throne-core daemon

struct Ui {
    child: Child,
    incoming: Receiver<Frame>,
    id: u64,
    sequence: u64,
    events: Vec<Event>,
}

impl Ui {
    fn launch(data_dir: &Path) -> Self {
        let mut child = Program::new(EXE)
            .arg("serve")
            .arg("--data-dir")
            .arg(data_dir)
            .arg("--engine-dir")
            .arg(engine_dir())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn throne-core");
        let mut out = child.stdout.take().expect("daemon stdout");
        let (tx, incoming) = mpsc::channel();
        thread::spawn(move || {
            while let Ok(Some(frame)) = ipc::read(&mut out) {
                if tx.send(frame).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            incoming,
            id: 0,
            sequence: 0,
            events: Vec::new(),
        }
    }

    #[cfg(windows)]
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn next(&mut self, timeout: Duration) -> Option<Result<Reply>> {
        let frame = self
            .incoming
            .recv_timeout(timeout)
            .expect("timed out waiting for IPC frame from throne-core");
        match frame {
            Frame::Response { id, result } => {
                assert_eq!(self.id, id);
                Some(Ok(result))
            }
            Frame::Error { id, code } => {
                assert_eq!(self.id, id);
                Some(Err(code))
            }
            Frame::Event { sequence, event } => {
                assert!(sequence > self.sequence);
                self.sequence = sequence;
                self.events.push(event);
                None
            }
        }
    }

    fn call(&mut self, cmd: C) -> Result<Reply> {
        self.id += 1;
        ipc::write(
            self.child.stdin.as_mut().expect("daemon stdin"),
            &Request::new(self.id, cmd),
        )
        .expect("write IPC request");
        loop {
            if let Some(reply) = self.next(Duration::from_secs(30)) {
                return reply;
            }
        }
    }

    fn ok(&mut self, cmd: C) -> Reply {
        self.call(cmd).expect("IPC command failed")
    }

    fn hello(&mut self) -> Capabilities {
        let Reply::Hello {
            version,
            capabilities,
            ..
        } = self.ok(C::Hello {})
        else {
            panic!("expected Hello reply");
        };
        assert_eq!(version, 1);
        assert!(capabilities.sing_box, "sing-box capability missing");
        assert!(capabilities.xray, "xray capability missing");
        self.ok(C::Subscribe {
            topics: vec![
                Topic::State,
                Topic::Log,
                Topic::Stats,
                Topic::Jobs,
                Topic::Catalog,
            ],
        });
        capabilities
    }

    fn default_group_id(&mut self) -> Id {
        let Reply::Groups(groups) = self.ok(C::Groups {}) else {
            panic!("expected Groups reply");
        };
        groups[0].id
    }

    fn wait_job(&mut self, job_id: u64, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(err) = self.events.iter().find_map(|ev| match ev {
                Event::Finished {
                    job_id: id, error, ..
                } if *id == job_id => Some(*error),
                _ => None,
            }) {
                return err.map_or(Ok(()), Err);
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .expect("timed out waiting for job completion");
            assert!(self.next(remaining).is_none());
        }
    }

    fn wait_event<T>(
        &mut self,
        timeout: Duration,
        mut matcher: impl FnMut(&Event) -> Option<T>,
    ) -> T {
        let deadline = Instant::now() + timeout;
        let mut cursor = 0;
        loop {
            while cursor < self.events.len() {
                if let Some(found) = matcher(&self.events[cursor]) {
                    return found;
                }
                cursor += 1;
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .expect("timed out waiting for expected IPC event");
            assert!(self.next(remaining).is_none());
        }
    }

    fn exit(&mut self) {
        assert!(matches!(self.ok(C::Shutdown {}), Reply::Ok));
        wait_exit(&mut self.child);
    }
}

impl Drop for Ui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_exit(child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            assert!(status.success(), "throne-core exited with {status}");
            return;
        }
        assert!(Instant::now() < deadline, "throne-core exit timed out");
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_port_closed(port: u16, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while TcpStream::connect_timeout(
        &(Ipv4Addr::LOCALHOST, port).into(),
        Duration::from_millis(80),
    )
    .is_ok()
    {
        assert!(
            Instant::now() < deadline,
            "port 127.0.0.1:{port} remained open past deadline"
        );
        thread::sleep(Duration::from_millis(40));
    }
}

// Local loopback mock servers (HTTP target, SOCKS5 proxy, HTTP CONNECT proxy)

struct HttpTarget {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl HttpTarget {
    fn start(body: Vec<u8>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind http target");
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let h_hits = hits.clone();
        let h_stop = stop.clone();
        let handle = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if h_stop.load(Ordering::Acquire) {
                    break;
                }
                let body = body.clone();
                let hits = h_hits.clone();
                thread::spawn(move || {
                    let mut stream = stream;
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.ends_with(b"\r\n\r\n") && req.len() < 8192 {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    hits.fetch_add(1, Ordering::AcqRel);
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(&body);
                    let _ = stream.flush();
                });
            }
        });
        Self {
            port,
            hits,
            stop,
            handle: Some(handle),
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::Acquire)
    }
}

impl Drop for HttpTarget {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn relay_bidirectional(a: TcpStream, b: TcpStream) {
    let Ok(mut a_read) = a.try_clone() else {
        return;
    };
    let Ok(mut b_write) = b.try_clone() else {
        return;
    };
    let mut b_read = b;
    let mut a_write = a;
    let t = thread::spawn(move || {
        let _ = std::io::copy(&mut a_read, &mut b_write);
        let _ = b_write.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut b_read, &mut a_write);
    let _ = a_write.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

/// Minimal RFC 1928 SOCKS5 (no-auth, CONNECT only) server on loopback.
/// Resolves `.test` domains to `127.0.0.1` so routing tests stay 100% offline.
struct MockSocks5Proxy {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockSocks5Proxy {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind socks5 proxy");
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let h_hits = hits.clone();
        let h_stop = stop.clone();
        let handle = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if h_stop.load(Ordering::Acquire) {
                    break;
                }
                let hits = h_hits.clone();
                thread::spawn(move || {
                    let _ = handle_socks5_client(stream, &hits);
                });
            }
        });
        Self {
            port,
            hits,
            stop,
            handle: Some(handle),
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::Acquire)
    }
}

impl Drop for MockSocks5Proxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_socks5_client(mut client: TcpStream, hits: &AtomicUsize) -> std::io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting)?;
    if greeting[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    client.read_exact(&mut methods)?;
    client.write_all(&[0x05, 0x00])?;

    let mut head = [0u8; 4];
    client.read_exact(&mut head)?;
    if head[0] != 0x05 || head[1] != 0x01 {
        let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        return Ok(());
    }
    let target: SocketAddr = match head[3] {
        0x01 => {
            let mut buf = [0u8; 6];
            client.read_exact(&mut buf)?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            SocketAddr::from((ip, port))
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len)?;
            let mut host = vec![0u8; len[0] as usize];
            client.read_exact(&mut host)?;
            let mut pbuf = [0u8; 2];
            client.read_exact(&mut pbuf)?;
            let port = u16::from_be_bytes(pbuf);
            let host_str = String::from_utf8_lossy(&host);
            let ip = if host_str.ends_with(".test") || host_str == "localhost" {
                Ipv4Addr::LOCALHOST
            } else {
                host_str.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::LOCALHOST)
            };
            SocketAddr::from((ip, port))
        }
        0x04 => {
            let mut buf = [0u8; 18];
            client.read_exact(&mut buf)?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            SocketAddr::from((ip, port))
        }
        _ => {
            let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            return Ok(());
        }
    };

    if !target.ip().is_loopback() {
        let _ = client.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        return Ok(());
    }

    let upstream = match TcpStream::connect_timeout(&target, Duration::from_secs(5)) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            return Ok(());
        }
    };
    hits.fetch_add(1, Ordering::AcqRel);
    client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])?;
    client.set_read_timeout(None)?;
    relay_bidirectional(client, upstream);
    Ok(())
}

/// Local HTTP CONNECT proxy with optional artificial delay before answering.
/// For loopback targets it tunnels traffic; for non-loopback targets (e.g.
/// `probe.invalid:443`) it sleeps `delay` and returns `403 Forbidden`, letting
/// tests verify real `CONNECT` delivery and latency differentials offline.
struct MockHttpProxy {
    port: u16,
    hits: Arc<AtomicUsize>,
    connect_hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockHttpProxy {
    fn start(delay: Duration) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind http proxy");
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let connect_hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let h_hits = hits.clone();
        let h_connect = connect_hits.clone();
        let h_stop = stop.clone();
        let handle = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if h_stop.load(Ordering::Acquire) {
                    break;
                }
                let hits = h_hits.clone();
                let connect_hits = h_connect.clone();
                thread::spawn(move || {
                    let _ = handle_http_proxy_client(stream, delay, &hits, &connect_hits);
                });
            }
        });
        Self {
            port,
            hits,
            connect_hits,
            stop,
            handle: Some(handle),
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::Acquire)
    }

    fn connect_hits(&self) -> usize {
        self.connect_hits.load(Ordering::Acquire)
    }
}

impl Drop for MockHttpProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_http_proxy_client(
    mut client: TcpStream,
    delay: Duration,
    hits: &AtomicUsize,
    connect_hits: &AtomicUsize,
) -> std::io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 1024];
    while !raw.ends_with(b"\r\n\r\n") && raw.len() < 8192 {
        match client.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(e) => return Err(e),
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let first_line = text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let authority = parts.next().unwrap_or("");
    if !delay.is_zero() {
        thread::sleep(delay);
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        connect_hits.fetch_add(1, Ordering::AcqRel);
        if let Ok(addr) = authority.parse::<SocketAddr>()
            && addr.ip().is_loopback()
            && let Ok(upstream) = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        {
            hits.fetch_add(1, Ordering::AcqRel);
            client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
            client.set_read_timeout(None)?;
            relay_bidirectional(client, upstream);
            return Ok(());
        }
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
    Ok(())
}

/// Minimal local UDP DNS server that answers `A` queries with `127.0.0.1`
/// and `AAAA`/other queries with an empty `NOERROR` reply so routing tests can
/// resolve arbitrary `.test` domains through `sing-box`'s `dns-direct` offline.
struct MockDnsServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockDnsServer {
    fn start() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind mock dns");
        let port = socket.local_addr().unwrap().port();
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let h_stop = stop.clone();
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 512];
            while !h_stop.load(Ordering::Acquire) {
                let Ok((n, peer)) = socket.recv_from(&mut buf) else {
                    continue;
                };
                if n < 12 {
                    continue;
                }
                // Walk QNAME to find end of the first question.
                let mut pos = 12;
                while pos < n && buf[pos] != 0 {
                    pos += 1 + buf[pos] as usize;
                }
                if pos + 5 > n {
                    continue;
                }
                let qend = pos + 5;
                let qtype = u16::from_be_bytes([buf[pos + 1], buf[pos + 2]]);
                let mut resp = Vec::with_capacity(qend + 16);
                // Transaction ID
                resp.extend_from_slice(&buf[0..2]);
                // Flags: QR=1, RD=copied, RA=1, RCODE=0 (NOERROR)
                let rd = buf[2] & 0x01;
                resp.extend_from_slice(&[0x81 | rd, 0x80]);
                // QDCOUNT=1, ANCOUNT=(1 if A else 0), NSCOUNT=0, ARCOUNT=0
                let ancount: u16 = if qtype == 1 { 1 } else { 0 };
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&ancount.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                // Echo original question
                resp.extend_from_slice(&buf[12..qend]);
                if qtype == 1 {
                    // Pointer to QNAME at offset 12, TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, 127.0.0.1
                    resp.extend_from_slice(&[
                        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
                        127, 0, 0, 1,
                    ]);
                }
                let _ = socket.send_to(&resp, peer);
            }
        });
        Self {
            port,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockDnsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Send an HTTP/1.1 GET through sing-box's mixed inbound proxy.
fn http_get_via_mixed(
    mixed_port: u16,
    target_host: &str,
    target_port: u16,
    path: &str,
) -> std::io::Result<String> {
    let mut stream = TcpStream::connect_timeout(
        &(Ipv4Addr::LOCALHOST, mixed_port).into(),
        Duration::from_secs(5),
    )?;
    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    write!(
        stream,
        "GET http://{target_host}:{target_port}{path} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nConnection: close\r\n\r\n"
    )?;
    stream.flush()?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    Ok(resp)
}

/// Return `(pid, lowercase_name)` for direct child processes of `parent_pid`.
#[cfg(windows)]
fn child_processes(parent_pid: u32) -> Vec<(u32, String)> {
    let script = format!(
        "Get-CimInstance Win32_Process -Filter 'ParentProcessId={parent_pid}' | ForEach-Object {{ \"$($_.ProcessId) $($_.Name)\" }}"
    );
    let out = Program::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .expect("query child processes");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            let pid = it.next()?.parse::<u32>().ok()?;
            let name = it.next()?.to_ascii_lowercase();
            Some((pid, name))
        })
        .collect()
}

#[cfg(windows)]
fn pid_alive(pid: u32) -> bool {
    let script = format!(
        "if (Get-Process -Id {pid} -ErrorAction SilentlyContinue) {{ 'ALIVE' }} else {{ 'GONE' }}"
    );
    let out = Program::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .expect("check pid alive");
    String::from_utf8_lossy(&out.stdout).trim() == "ALIVE"
}

// Live sing-box end-to-end proxy flow and stats

#[test]
#[ignore = "requires THRONE_TEST_ENGINES with sing-box and Xray"]
fn live_sing_box_proxy_flow_and_stats() {
    let payload = format!("THRONE-E2E-SINGBOX-OK|{}", "A".repeat(4096));
    let target = HttpTarget::start(payload.into_bytes());
    let upstream_socks = MockSocks5Proxy::start();

    let dir = tempfile::tempdir().unwrap();
    let mut ui = Ui::launch(dir.path());
    ui.hello();
    let gid = ui.default_group_id();

    ui.ok(C::SetSettings {
        settings: Box::new(Settings {
            mixed_port: 0,
            stats: true,
            ..Settings::default()
        }),
    });

    let link = Secret(format!(
        "socks5://127.0.0.1:{}#LiveSingBoxSocks",
        upstream_socks.port
    ));
    let Reply::Changes(changes) = ui.ok(C::Import {
        group_id: gid,
        data: link,
        replace: false,
    }) else {
        panic!("expected Changes reply");
    };
    let profile_id = changes.added[0];

    let start = Start {
        profile_id,
        ..Start::default()
    };
    assert!(matches!(
        ui.ok(C::Validate {
            start: start.clone()
        }),
        Reply::Ok
    ));
    let Reply::Status(runtime) = ui.ok(C::Start { start }) else {
        panic!("expected Status reply");
    };
    let mixed_port = runtime.mixed_port.expect("mixed port assigned");
    assert_eq!(runtime.profile_id, Some(profile_id));

    for i in 0..3 {
        let resp = http_get_via_mixed(mixed_port, "127.0.0.1", target.port, &format!("/req/{i}"))
            .expect("HTTP request through sing-box failed");
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "unexpected HTTP status: {resp}"
        );
        assert!(
            resp.contains("THRONE-E2E-SINGBOX-OK"),
            "missing expected payload"
        );
    }

    assert!(
        upstream_socks.hits() >= 3,
        "expected >= 3 hits on upstream SOCKS5 proxy, got {}",
        upstream_socks.hits()
    );
    assert!(
        target.hits() >= 3,
        "expected >= 3 hits on HTTP target, got {}",
        target.hits()
    );

    // Wait for live periodic Event::Stats reflecting transferred bytes.
    let sampled = ui.wait_event(Duration::from_secs(8), |ev| match ev {
        Event::Stats(s) if s.totals.up > 0 && s.totals.down >= 3 * 4096 => Some(s.clone()),
        _ => None,
    });
    assert!(sampled.totals.up > 0);
    assert!(sampled.totals.down >= 3 * 4096);

    let Reply::Stats(stats) = ui.ok(C::Stats {}) else {
        panic!("expected Stats reply");
    };
    assert!(stats.totals.up > 0 && stats.totals.down >= 3 * 4096);
    assert!(stats.core_memory_bytes.is_some_and(|m| m > 0));

    let Reply::Traffic(page) = ui.ok(C::Traffic {
        scope: TrafficScope::Profiles,
        from: 0,
        until: i64::MAX,
        offset: 0,
        limit: 16,
    }) else {
        panic!("expected Traffic reply");
    };
    assert!(
        page.rows
            .iter()
            .any(|r| r.subject == Subject::Profile(profile_id)
                && r.bytes.up > 0
                && r.bytes.down > 0),
        "expected recorded traffic for profile {profile_id}, got {:?}",
        page.rows
    );

    let Reply::Status(stopped) = ui.ok(C::Stop {}) else {
        panic!("expected Status reply on Stop");
    };
    assert!(stopped.profile_id.is_none());
    assert!(stopped.mixed_port.is_none());
    wait_port_closed(mixed_port, Duration::from_secs(5));

    #[cfg(windows)]
    {
        let remaining = child_processes(ui.pid());
        assert!(
            remaining.is_empty(),
            "orphan engine processes survived Stop: {remaining:?}"
        );
    }

    ui.exit();
}

// Live Xray bridge and sing-box end-to-end flow

#[test]
#[ignore = "requires THRONE_TEST_ENGINES with sing-box and Xray"]
fn live_xray_bridge_and_sing_box_flow() {
    let payload = format!("THRONE-E2E-XRAY-BRIDGE-OK|{}", "X".repeat(4096));
    let target = HttpTarget::start(payload.into_bytes());
    let upstream_socks = MockSocks5Proxy::start();

    let dir = tempfile::tempdir().unwrap();
    let mut ui = Ui::launch(dir.path());
    ui.hello();
    let gid = ui.default_group_id();

    ui.ok(C::SetSettings {
        settings: Box::new(Settings {
            mixed_port: 0,
            stats: true,
            ..Settings::default()
        }),
    });

    // Xray-format outbound forces throne-core to spawn both xray.exe and
    // sing-box.exe linked over an authenticated loopback SOCKS bridge.
    let xray_profile = throne_config::from_value(json!({
        "tag": "LiveXraySocks",
        "protocol": "socks",
        "settings": {
            "servers": [{
                "address": "127.0.0.1",
                "port": upstream_socks.port
            }]
        }
    }))
    .expect("valid xray profile");
    assert_eq!(xray_profile.kind, Protocol::Xray);

    let Reply::Id(profile_id) = ui.ok(C::SaveProfile {
        id: None,
        group_id: gid,
        profile: xray_profile,
    }) else {
        panic!("expected Id reply");
    };

    let start = Start {
        profile_id,
        ..Start::default()
    };
    assert!(matches!(
        ui.ok(C::Validate {
            start: start.clone()
        }),
        Reply::Ok
    ));
    let Reply::Status(runtime) = ui.ok(C::Start { start }) else {
        panic!("expected Status reply");
    };
    let mixed_port = runtime.mixed_port.expect("mixed port");

    #[cfg(windows)]
    let children = {
        let procs = child_processes(ui.pid());
        assert!(
            procs.iter().any(|(_, name)| name.contains("sing-box")),
            "expected sing-box.exe child process, got {procs:?}"
        );
        assert!(
            procs.iter().any(|(_, name)| name.contains("xray")),
            "expected xray.exe child process, got {procs:?}"
        );
        procs
    };

    for i in 0..2 {
        let resp = http_get_via_mixed(mixed_port, "127.0.0.1", target.port, &format!("/xray/{i}"))
            .expect("HTTP request via sing-box -> xray bridge failed");
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "unexpected: {resp}");
        assert!(resp.contains("THRONE-E2E-XRAY-BRIDGE-OK"));
    }

    assert!(upstream_socks.hits() >= 2);
    assert!(target.hits() >= 2);

    let sampled = ui.wait_event(Duration::from_secs(8), |ev| match ev {
        Event::Stats(s) if s.totals.up > 0 && s.totals.down >= 2 * 4096 => Some(s.clone()),
        _ => None,
    });
    assert!(sampled.totals.down >= 2 * 4096);

    ui.ok(C::Stop {});
    wait_port_closed(mixed_port, Duration::from_secs(5));

    #[cfg(windows)]
    {
        let deadline = Instant::now() + Duration::from_secs(5);
        for (pid, name) in children {
            while pid_alive(pid) {
                assert!(
                    Instant::now() < deadline,
                    "child process {name} (pid {pid}) survived Stop"
                );
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    ui.exit();
}

// Live routing, exceptions, and local SRS rule-set

#[test]
#[ignore = "requires THRONE_TEST_ENGINES with sing-box and Xray"]
fn live_routing_exceptions_and_local_srs_ruleset() {
    let direct_target = HttpTarget::start(b"DIRECT-TARGET-OK".to_vec());
    let proxy_target = HttpTarget::start(b"PROXY-TARGET-OK".to_vec());
    let upstream_socks = MockSocks5Proxy::start();
    let mock_dns = MockDnsServer::start();

    // Compile a real binary .srs rule-set using sing-box.
    let tmp = tempfile::tempdir().unwrap();
    let srs_src = tmp.path().join("block-rule.json");
    let srs_bin = tmp.path().join("block-rule.srs");
    std::fs::write(
        &srs_src,
        br#"{"version":2,"rules":[{"domain_suffix":["blocked-srs.test"]}]}"#,
    )
    .unwrap();
    let sing_exe = engine_dir().join(format!("sing-box{}", std::env::consts::EXE_SUFFIX));
    assert!(
        Program::new(&sing_exe)
            .args(["rule-set", "compile", "-o"])
            .arg(&srs_bin)
            .arg(&srs_src)
            .status()
            .expect("compile srs")
            .success()
    );
    let srs_bytes = std::fs::read(&srs_bin).unwrap();
    let digest = format!("{:x}", Sha256::digest(&srs_bytes));
    let managed_file = RuleSet::managed_file(&digest).unwrap();

    let data_dir = tempfile::tempdir().unwrap();
    let mut ui = Ui::launch(data_dir.path());
    ui.hello();
    let gid = ui.default_group_id();

    let Reply::Job(install_job) = ui.ok(C::InstallRuleSet {
        source: RuleSetSource::Base64(Secret(standard64(&srs_bytes))),
        sha256: digest,
    }) else {
        panic!("expected Job reply");
    };
    ui.wait_job(install_job, Duration::from_secs(20))
        .expect("install srs rule-set");

    // Route DNS queries for direct/excepted domains to our offline loopback DNS.
    ui.ok(C::SetSettings {
        settings: Box::new(Settings {
            mixed_port: 0,
            dns: Dns {
                direct: format!("udp://127.0.0.1:{}", mock_dns.port),
                remote: format!("udp://127.0.0.1:{}", mock_dns.port),
                strategy: DnsStrategy::Ipv4Only,
                ..Dns::default()
            },
            ..Settings::default()
        }),
    });

    let Reply::Changes(changes) = ui.ok(C::Import {
        group_id: gid,
        data: Secret(format!(
            "socks5://127.0.0.1:{}#RoutingUpstream",
            upstream_socks.port
        )),
        replace: false,
    }) else {
        panic!("expected Changes reply");
    };
    let profile_id = changes.added[0];

    let route = Route {
        name: "LiveRoutingE2E".into(),
        default_outbound: Target::PROXY,
        rule_set: vec![RuleSet {
            tag: "local-block".into(),
            file: managed_file,
            origin: None,
        }],
        rules: vec![
            Rule {
                rule_set: vec!["local-block".into()],
                action: Action::Reject,
                ..Rule::default()
            },
            Rule {
                domain_suffix: vec!["direct.test".into()],
                outbound: Some(Target::DIRECT),
                ..Rule::default()
            },
        ],
        ..Route::default()
    };
    let Reply::Id(route_id) = ui.ok(C::SaveRoute {
        id: None,
        route: Box::new(route),
    }) else {
        panic!("expected route Id");
    };

    // Add a dynamic exception rule via IPC and verify Explain agrees.
    ui.ok(C::Exceptions {
        route_ids: vec![route_id],
        entries: vec!["excepted.test".into()],
        remove: false,
    });
    let Reply::Decision(dec) = ui.ok(C::Explain {
        route_id,
        probe: Box::new(Probe {
            domain: Some("www.excepted.test".into()),
            ..Probe::default()
        }),
    }) else {
        panic!("expected Decision");
    };
    assert_eq!(dec.target, Some(Target::DIRECT));

    let Reply::Status(runtime) = ui.ok(C::Start {
        start: Start {
            profile_id,
            route_id: Some(route_id),
            ..Start::default()
        },
    }) else {
        panic!("expected Status");
    };
    let mixed_port = runtime.mixed_port.expect("mixed port");

    // 1. Blocked via compiled .srs rule-set: must fail and hit neither target nor proxy.
    let blocked = http_get_via_mixed(mixed_port, "ads.blocked-srs.test", direct_target.port, "/");
    assert!(
        !blocked
            .as_ref()
            .is_ok_and(|body| body.contains("DIRECT-TARGET-OK")),
        "blocked domain unexpectedly succeeded: {blocked:?}"
    );
    assert_eq!(direct_target.hits(), 0, "blocked request reached target");
    assert_eq!(upstream_socks.hits(), 0, "blocked request reached proxy");

    // 2. Direct rule: hits direct_target directly without touching upstream proxy.
    let direct_resp = http_get_via_mixed(mixed_port, "app.direct.test", direct_target.port, "/")
        .expect("direct request failed");
    assert!(direct_resp.contains("DIRECT-TARGET-OK"));
    assert_eq!(direct_target.hits(), 1);
    assert_eq!(upstream_socks.hits(), 0);

    // 3. Exception rule (`C::Exceptions`): also goes direct.
    let exc_resp = http_get_via_mixed(mixed_port, "www.excepted.test", direct_target.port, "/")
        .expect("exception request failed");
    assert!(exc_resp.contains("DIRECT-TARGET-OK"));
    assert_eq!(direct_target.hits(), 2);
    assert_eq!(upstream_socks.hits(), 0);

    // 4. Default proxy target: goes through MockSocks5Proxy to proxy_target.
    let proxied_resp = http_get_via_mixed(mixed_port, "api.proxied.test", proxy_target.port, "/")
        .expect("proxied request failed");
    assert!(proxied_resp.contains("PROXY-TARGET-OK"));
    assert!(upstream_socks.hits() >= 1);
    assert_eq!(proxy_target.hits(), 1);

    ui.ok(C::Stop {});
    wait_port_closed(mixed_port, Duration::from_secs(5));
    ui.exit();
}

// Live proxy chain (2-hop detour)

#[test]
#[ignore = "requires THRONE_TEST_ENGINES with sing-box and Xray"]
fn live_proxy_chain_two_hop_detour() {
    let target = HttpTarget::start(b"THRONE-E2E-CHAIN-2HOP-OK".to_vec());
    let hop1 = MockSocks5Proxy::start();
    let hop2 = MockSocks5Proxy::start();

    let dir = tempfile::tempdir().unwrap();
    let mut ui = Ui::launch(dir.path());
    ui.hello();
    let gid = ui.default_group_id();

    ui.ok(C::SetSettings {
        settings: Box::new(Settings {
            mixed_port: 0,
            ..Settings::default()
        }),
    });

    let Reply::Id(hop1_id) = ui.ok(C::SaveProfile {
        id: None,
        group_id: gid,
        profile: throne_config::from_value(json!({
            "type": "socks",
            "tag": "Hop1Entry",
            "server": "127.0.0.1",
            "server_port": hop1.port
        }))
        .unwrap(),
    }) else {
        panic!("expected hop1 id");
    };
    let Reply::Id(hop2_id) = ui.ok(C::SaveProfile {
        id: None,
        group_id: gid,
        profile: throne_config::from_value(json!({
            "type": "socks",
            "tag": "Hop2Exit",
            "server": "127.0.0.1",
            "server_port": hop2.port
        }))
        .unwrap(),
    }) else {
        panic!("expected hop2 id");
    };
    let Reply::Id(chain_id) = ui.ok(C::SaveProfile {
        id: None,
        group_id: gid,
        profile: throne_config::from_value(json!({
            "type": "chain",
            "name": "TwoHopDetour",
            "list": [hop1_id, hop2_id]
        }))
        .unwrap(),
    }) else {
        panic!("expected chain id");
    };

    let Reply::Status(runtime) = ui.ok(C::Start {
        start: Start {
            profile_id: chain_id,
            ..Start::default()
        },
    }) else {
        panic!("expected Status");
    };
    let mixed_port = runtime.mixed_port.expect("mixed port");

    for i in 0..2 {
        let resp = http_get_via_mixed(mixed_port, "127.0.0.1", target.port, &format!("/chain/{i}"))
            .expect("2-hop chain request failed");
        assert!(resp.contains("THRONE-E2E-CHAIN-2HOP-OK"));
    }

    assert!(
        hop1.hits() >= 2,
        "expected entry hop1 hits >= 2, got {}",
        hop1.hits()
    );
    assert!(
        hop2.hits() >= 2,
        "expected exit hop2 hits >= 2, got {}",
        hop2.hits()
    );
    assert!(
        target.hits() >= 2,
        "expected target hits >= 2, got {}",
        target.hits()
    );

    ui.ok(C::Stop {});
    wait_port_closed(mixed_port, Duration::from_secs(5));
    ui.exit();
}

// Live URL-test / latency probe and AutoSelector ranking + switching

#[test]
#[ignore = "requires THRONE_TEST_ENGINES with sing-box and Xray"]
fn live_latency_probe_and_autoselector_ranking() {
    let target = HttpTarget::start(b"AUTOSELECTOR-TARGET-OK".to_vec());
    let fast_proxy = MockHttpProxy::start(Duration::from_millis(10));
    let slow_proxy = MockHttpProxy::start(Duration::from_millis(220));
    // Bind and immediately release a port so TCP connect fails deterministically.
    let dead_port = {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        l.local_addr().unwrap().port()
    };

    let dir = tempfile::tempdir().unwrap();
    let mut ui = Ui::launch(dir.path());
    ui.hello();
    let gid = ui.default_group_id();

    ui.ok(C::SetSettings {
        settings: Box::new(Settings {
            mixed_port: 0,
            test_timeout_ms: 8000,
            test_concurrency: 1,
            ..Settings::default()
        }),
    });

    let save_http = |ui: &mut Ui, tag: &str, port: u16| -> Id {
        let Reply::Id(id) = ui.ok(C::SaveProfile {
            id: None,
            group_id: gid,
            profile: throne_config::from_value(json!({
                "type": "http",
                "tag": tag,
                "server": "127.0.0.1",
                "server_port": port
            }))
            .unwrap(),
        }) else {
            panic!("expected profile Id");
        };
        id
    };

    let fast_id = save_http(&mut ui, "FastProxy", fast_proxy.port);
    let slow_id = save_http(&mut ui, "SlowProxy", slow_proxy.port);
    let dead_id = save_http(&mut ui, "DeadProxy", dead_port);

    // Phase A: Live URL-test through ephemeral sing-box processes.
    // Both reachable proxies receive real CONNECT probe requests and exhibit
    // the expected artificial latency differential (10ms vs 220ms).
    let Reply::Job(url_job) = ui.ok(C::Test {
        ids: vec![fast_id, slow_id, dead_id],
        kind: TestKind::Url,
        url: Some(Secret("https://probe.invalid/generate_204".into())),
    }) else {
        panic!("expected Job");
    };
    ui.wait_job(url_job, Duration::from_secs(30))
        .expect("URL test job finished");

    let mut url_elapsed = std::collections::HashMap::new();
    for ev in &ui.events {
        if let Event::Test { job_id, result } = ev
            && *job_id == url_job
        {
            url_elapsed.insert(result.profile_id, result.elapsed_ms);
        }
    }
    assert!(
        fast_proxy.connect_hits() >= 1,
        "fast proxy never received sing-box CONNECT probe"
    );
    assert!(
        slow_proxy.connect_hits() >= 1,
        "slow proxy never received sing-box CONNECT probe"
    );
    let fast_ms = *url_elapsed.get(&fast_id).expect("fast probe result");
    let slow_ms = *url_elapsed.get(&slow_id).expect("slow probe result");
    assert!(fast_ms > 0, "expected non-zero fast probe elapsed time");
    assert!(
        slow_ms >= 200,
        "expected slow proxy probe ({slow_ms}ms) to include the 220ms proxy delay"
    );

    // Phase B: TCP latency probe populates fresh positive latency for live
    // proxies and marks the closed port unavailable.
    let Reply::Job(tcp_job) = ui.ok(C::Test {
        ids: vec![fast_id, slow_id, dead_id],
        kind: TestKind::Tcp,
        url: None,
    }) else {
        panic!("expected Job");
    };
    ui.wait_job(tcp_job, Duration::from_secs(20))
        .expect("TCP test job finished");

    let mut tcp_results = std::collections::HashMap::new();
    for ev in &ui.events {
        if let Event::Test { job_id, result } = ev
            && *job_id == tcp_job
        {
            tcp_results.insert(result.profile_id, (result.latency_ms, result.error));
        }
    }
    assert!(
        tcp_results[&fast_id].0.is_some_and(|ms| ms > 0),
        "fast proxy TCP probe should succeed: {:?}",
        tcp_results[&fast_id]
    );
    assert!(
        tcp_results[&slow_id].0.is_some_and(|ms| ms > 0),
        "slow proxy TCP probe should succeed: {:?}",
        tcp_results[&slow_id]
    );
    assert!(
        tcp_results[&dead_id].0.is_none() && tcp_results[&dead_id].1.is_some(),
        "dead proxy TCP probe should fail: {:?}",
        tcp_results[&dead_id]
    );

    // Phase C: AutoSelector ranks available members, excludes the dead member,
    // and supports live switching verified with real traffic.
    let Reply::Id(selector_id) = ui.ok(C::SaveProfile {
        id: None,
        group_id: gid,
        profile: throne_config::from_value(json!({
            "type": "autoselector",
            "name": "LiveAutoSelector",
            "gid": gid,
            "mode": "urltest",
            "test_url": "https://probe.invalid/generate_204",
            "exclude_unavailable": true,
            "pinned_id": fast_id
        }))
        .unwrap(),
    }) else {
        panic!("expected selector Id");
    };

    let Reply::SelectorPlan(plan) = ui.ok(C::SelectorPlan {
        profile_id: selector_id,
    }) else {
        panic!("expected SelectorPlan");
    };
    assert!(plan.built.contains(&fast_id));
    assert!(plan.built.contains(&slow_id));
    assert!(!plan.built.contains(&dead_id));
    assert!(
        plan.rejected
            .iter()
            .any(|r| r.id == dead_id && r.reason == SkipReason::Unavailable),
        "expected dead_id rejected as Unavailable, got {:?}",
        plan.rejected
    );

    let Reply::Status(runtime) = ui.ok(C::Start {
        start: Start {
            profile_id: selector_id,
            ..Start::default()
        },
    }) else {
        panic!("expected Status");
    };
    let mixed_port = runtime.mixed_port.expect("mixed port");

    let Reply::Selection(sel) = ui.ok(C::Selector {}) else {
        panic!("expected Selection");
    };
    assert_eq!(sel.active_id, Some(fast_id));
    assert_eq!(sel.pinned_id, Some(fast_id));
    assert!(sel.members.contains(&format!("member-{fast_id}")));
    assert!(sel.members.contains(&format!("member-{slow_id}")));
    assert!(!sel.members.contains(&format!("member-{dead_id}")));

    // Traffic while pinned to fast_id must flow through fast_proxy quickly.
    let fast_before = fast_proxy.hits();
    let slow_before = slow_proxy.hits();
    let t_fast = Instant::now();
    let resp1 = http_get_via_mixed(mixed_port, "127.0.0.1", target.port, "/sel-fast")
        .expect("request via pinned fast_id failed");
    let fast_rtt = t_fast.elapsed();
    assert!(resp1.contains("AUTOSELECTOR-TARGET-OK"));
    assert_eq!(fast_proxy.hits(), fast_before + 1);
    assert_eq!(slow_proxy.hits(), slow_before);

    // Switch live via IPC to slow_id and verify traffic switches to slow_proxy
    // and exhibits the artificial 220ms proxy delay.
    ui.ok(C::Select { member: slow_id });
    let Reply::Selection(sel_slow) = ui.ok(C::Selector {}) else {
        panic!("expected Selection");
    };
    assert_eq!(sel_slow.selected, format!("member-{slow_id}"));
    assert_eq!(sel_slow.active_id, Some(slow_id));

    let t_slow = Instant::now();
    let resp2 = http_get_via_mixed(mixed_port, "127.0.0.1", target.port, "/sel-slow")
        .expect("request via switched slow_id failed");
    let slow_rtt = t_slow.elapsed();
    assert!(resp2.contains("AUTOSELECTOR-TARGET-OK"));
    assert_eq!(slow_proxy.hits(), slow_before + 1);
    assert!(
        slow_rtt >= Duration::from_millis(200) && slow_rtt > fast_rtt,
        "expected switched slow_id RTT ({slow_rtt:?}) > fast_id RTT ({fast_rtt:?})"
    );

    // Switch back to automatic mode and trigger a live Recheck job.
    ui.ok(C::Select { member: -1 });
    let Reply::Selection(sel_auto) = ui.ok(C::Selector {}) else {
        panic!("expected Selection");
    };
    assert_eq!(sel_auto.selected, "automatic");

    let Reply::Job(recheck_job) = ui.ok(C::Recheck {}) else {
        panic!("expected Job for Recheck");
    };
    let _ = ui.wait_job(recheck_job, Duration::from_secs(20));

    let Reply::SelectorHistory(history) = ui.ok(C::SelectorHistory {
        profile_id: selector_id,
    }) else {
        panic!("expected SelectorHistory");
    };
    assert!(
        !history.is_empty(),
        "expected selector history to be recorded"
    );

    ui.ok(C::Stop {});
    wait_port_closed(mixed_port, Duration::from_secs(5));
    ui.exit();
}

// Live crash / parent-exit and orphan cleanup

#[test]
#[ignore = "requires THRONE_TEST_ENGINES with sing-box and Xray"]
fn live_crash_kill_cleans_up_child_engine_pids() {
    let upstream_socks = MockSocks5Proxy::start();

    let dir = tempfile::tempdir().unwrap();
    let mut ui = Ui::launch(dir.path());
    ui.hello();
    let gid = ui.default_group_id();

    ui.ok(C::SetSettings {
        settings: Box::new(Settings {
            mixed_port: 0,
            ..Settings::default()
        }),
    });

    // Use an Xray-backed profile so BOTH sing-box.exe and xray.exe are active
    // inside throne-core's Job Object when throne-core is abruptly killed.
    let Reply::Id(profile_id) = ui.ok(C::SaveProfile {
        id: None,
        group_id: gid,
        profile: throne_config::from_value(json!({
            "tag": "CrashCleanupXray",
            "protocol": "socks",
            "settings": {
                "servers": [{
                    "address": "127.0.0.1",
                    "port": upstream_socks.port
                }]
            }
        }))
        .unwrap(),
    }) else {
        panic!("expected Id");
    };

    let Reply::Status(runtime) = ui.ok(C::Start {
        start: Start {
            profile_id,
            ..Start::default()
        },
    }) else {
        panic!("expected Status");
    };
    let mixed_port = runtime.mixed_port.expect("mixed port");
    assert!(
        TcpStream::connect_timeout(
            &(Ipv4Addr::LOCALHOST, mixed_port).into(),
            Duration::from_secs(2)
        )
        .is_ok(),
        "mixed port not reachable before crash"
    );

    #[cfg(windows)]
    let child_pids = {
        let procs = child_processes(ui.pid());
        assert!(
            procs.iter().any(|(_, n)| n.contains("sing-box")),
            "missing sing-box child before crash: {procs:?}"
        );
        assert!(
            procs.iter().any(|(_, n)| n.contains("xray")),
            "missing xray child before crash: {procs:?}"
        );
        procs
    };

    // Abruptly terminate throne-core without Stop or Shutdown.
    ui.child.kill().expect("kill throne-core");
    let _ = ui.child.wait();

    // Windows Job Object (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) must reap both
    // sing-box.exe and xray.exe within seconds.
    wait_port_closed(mixed_port, Duration::from_secs(5));

    #[cfg(windows)]
    {
        let deadline = Instant::now() + Duration::from_secs(5);
        for (pid, name) in child_pids {
            while pid_alive(pid) {
                assert!(
                    Instant::now() < deadline,
                    "orphan engine {name} (pid {pid}) survived throne-core kill"
                );
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

#[test]
#[ignore = "requires THRONE_TEST_ENGINES with sing-box and Xray"]
fn live_sing_box_with_long_data_dir_over_260_chars() {
    let payload = b"THRONE-LONGPATH-E2E-OK".to_vec();
    let target = HttpTarget::start(payload);
    let upstream_socks = MockSocks5Proxy::start();

    let temp = tempfile::tempdir().unwrap();
    let mut long_dir = temp.path().to_path_buf();
    let mut idx = 0usize;
    while long_dir.to_str().unwrap().len() < 265 {
        long_dir.push(format!("live-long-{idx:02}-{}", "d".repeat(26)));
        idx += 1;
    }
    assert!(long_dir.to_str().unwrap().len() >= 260);

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Ok(native) = host_path(&self.0) {
                let _ = std::fs::remove_dir_all(native);
            }
        }
    }
    let _cleanup = Cleanup(long_dir.clone());

    // Exercises Client::connect normalization (XCORE-02), host_path idempotency (XCORE-01),
    // suspended Job Object spawn (XCORE-09), SQLite win32-longpath VFS, and real sing-box.exe.
    let mut client = ipc::Client::connect(
        Path::new(EXE),
        Some(&long_dir),
        Some(&engine_dir()),
        Duration::from_secs(15),
    )
    .expect("Client::connect on long --data-dir");
    assert!(client.capabilities().sing_box);

    let call = |c: &mut ipc::Client, cmd: C| -> Reply {
        let id = c.send(cmd).expect("send");
        loop {
            match c.receive(Duration::from_secs(30)).expect("receive") {
                Some(Frame::Response { id: rid, result }) if rid == id => return result,
                Some(Frame::Event { .. }) => continue,
                other => panic!("unexpected IPC response: {:?}", other.map(|_| "frame")),
            }
        }
    };

    let Reply::Groups(groups) = call(&mut client, C::Groups {}) else {
        panic!("expected Groups");
    };
    let gid = groups[0].id;

    call(
        &mut client,
        C::SetSettings {
            settings: Box::new(Settings {
                mixed_port: 0,
                stats: false,
                ..Settings::default()
            }),
        },
    );

    let link = Secret(format!(
        "socks5://127.0.0.1:{}#LongDirNode",
        upstream_socks.port
    ));
    let Reply::Changes(changes) = call(
        &mut client,
        C::Import {
            group_id: gid,
            data: link,
            replace: false,
        },
    ) else {
        panic!("expected Changes");
    };
    let profile_id = changes.added[0];

    let Reply::Status(runtime) = call(
        &mut client,
        C::Start {
            start: Start {
                profile_id,
                ..Start::default()
            },
        },
    ) else {
        panic!("expected Status");
    };
    let mixed_port = runtime.mixed_port.expect("mixed port");

    let resp = http_get_via_mixed(mixed_port, "127.0.0.1", target.port, "/long")
        .expect("HTTP request through sing-box with long --data-dir");
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "unexpected: {resp}");
    assert!(resp.contains("THRONE-LONGPATH-E2E-OK"));

    call(&mut client, C::Stop {});
    wait_port_closed(mixed_port, Duration::from_secs(5));
    client.shutdown(Duration::from_secs(10)).expect("shutdown");
}
