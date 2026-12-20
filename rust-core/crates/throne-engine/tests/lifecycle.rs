use serde_json::json;
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};
use throne_config::{Catalog, from_value};
use throne_engine::{Engines, Prepared, prepare_probe};
use throne_model::*;

struct Fixture;
impl Catalog for Fixture {
    fn profile(&self, id: Id) -> Result<(Id, Profile)> {
        let p = match id {
            1 => json!({"type":"direct"}),
            2 => json!({"protocol":"freedom","settings":{}}),
            3 => json!({"type":"socks","server":"127.0.0.1","server_port":1080}),
            _ => return Err(Error::NotFound),
        };
        Ok((0, from_value(p)?))
    }
    fn group(&self, _: Id) -> Result<Group> {
        Ok(Group::default())
    }
    fn members(&self, _: Id) -> Result<Vec<ProfileInfo>> {
        Ok(vec![])
    }
}

fn plan(id: Id, port: u16) -> Result<Prepared> {
    let settings = Settings {
        mixed_port: port,
        ..Settings::default()
    };
    Prepared::new(
        &Fixture,
        &settings,
        &Start {
            profile_id: id,
            ..Start::default()
        },
        &Route {
            name: "Test".into(),
            ..Route::default()
        },
    )
}
fn engines() -> Engines {
    let dir = PathBuf::from(std::env::var_os("THRONE_TEST_ENGINES").unwrap());
    Engines::new(&dir).unwrap()
}

#[test]
#[ignore = "requires both test engine directories, loopback only"]
fn real_dns_answers_with_no_mixed_listener() {
    use std::net::UdpSocket;
    for directory in ["THRONE_TEST_ENGINES", "THRONE_TEST_FORK"] {
        let engines = Engines::new(&PathBuf::from(std::env::var_os(directory).unwrap())).unwrap();
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let settings = Settings {
            mixed_enabled: false,
            dns: Dns {
                direct: "udp://127.0.0.1:9".into(),
                remote: "udp://127.0.0.1:9".into(),
                listen_port: Some(port),
                answers: vec![DnsAnswer {
                    selectors: vec!["suffix:site.invalid".into()],
                    ipv4: Some("192.0.2.42".parse().unwrap()),
                    ipv6: Some("2001:db8::42".parse().unwrap()),
                }],
                ..Dns::default()
            },
            ..Settings::default()
        };
        let plan = Prepared::new(
            &Fixture,
            &settings,
            &Start {
                profile_id: 1,
                ..Start::default()
            },
            &Route {
                name: "local".into(),
                ..Route::default()
            },
        )
        .unwrap();
        let mut child = engines.start(plan, &AtomicBool::new(false)).unwrap();
        assert_eq!(child.port(), None);
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        client.connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        for (kind, expected) in [
            (1, vec![192, 0, 2, 42]),
            (
                28,
                "2001:db8::42"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets()
                    .to_vec(),
            ),
        ] {
            let mut question =
                b"\x23\x45\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03app\x04site\x07invalid\x00"
                    .to_vec();
            question.extend_from_slice(&[0, kind, 0, 1]);
            client.send(&question).unwrap();
            let mut response = [0u8; 512];
            let size = client.recv(&mut response).unwrap();
            assert!(size > question.len());
            assert_eq!(response[..2], question[..2]);
            assert_eq!(response[3] & 0xf, 0);
            assert_eq!(response[6..8], [0, 1]);
            assert!(response[..size].ends_with(&expected));
        }
        child.ensure_running().unwrap();
    }
}

#[test]
fn reservations_and_missing_executable() {
    let dir = tempfile::tempdir().unwrap();
    assert!(Engines::new(Path::new("relative")).is_err());
    let e = Engines::new(dir.path()).unwrap();
    let prepared = plan(1, 0).unwrap();
    let port = prepared.port().unwrap();
    assert!(matches!(plan(1, port), Err(Error::Conflict)));
    assert_eq!(
        e.check(&prepared, &AtomicBool::new(false)),
        Err(Error::EngineMissing)
    );
    drop(prepared);
    assert!(plan(1, port).is_ok());
}

#[test]
fn test_cancellation_never_starts_a_proxy() {
    let tmp = tempfile::tempdir().unwrap();
    let e = Engines::new(tmp.path()).unwrap();
    for kind in [TestKind::Tcp, TestKind::Url] {
        let probe = prepare_probe(&Fixture, 3, kind, None, &Settings::default()).unwrap();
        assert_eq!(
            probe.run(&e, &AtomicBool::new(true)).error,
            Some(Error::Cancelled)
        );
    }
}

#[test]
#[ignore = "requires THRONE_TEST_ENGINES"]
fn roundtrip_via_real_mixed_and_xray() {
    let engines = engines();
    let cancel = AtomicBool::new(false);
    for id in [1, 2] {
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        target.set_nonblocking(true).unwrap();
        let addr = target.local_addr().unwrap();
        let plan = plan(id, 0).unwrap();
        let port = plan.port().unwrap();
        engines.check(&plan, &cancel).unwrap();
        let mut running = engines.start(plan, &cancel).unwrap();
        assert_eq!(running.port(), Some(port));
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            client,
            "GET http://{addr}/fixture HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let start = Instant::now();
        let (mut response, _) = loop {
            if let Ok(pair) = target.accept() {
                break pair;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "no upstream for profile {id}"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        response
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut request = [0; 1024];
        let n = response.read(&mut request).unwrap();
        assert!(
            std::str::from_utf8(&request[..n])
                .unwrap()
                .starts_with("GET /fixture")
        );
        let delta = running.sample().unwrap();
        let active = running.connections(0, 10).unwrap();
        assert!(active.iter().any(|c| c.closed_at.is_none()));
        assert!(
            delta
                .iter()
                .any(|(s, n)| *s == Subject::Profile(id) && n.up > 0),
            "missing counter for profile {id}"
        );
        response
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            .unwrap();
        drop(response);
        let mut data = String::new();
        client.read_to_string(&mut data).unwrap();
        assert!(data.ends_with("OK"));
        drop(client);
        let last = running.sample().unwrap();
        assert!(running.stats().totals.down > 0);
        assert!(
            last.iter()
                .any(|(subject, bytes)| *subject == Subject::Profile(id) && bytes.down > 0)
        );
        drop(running);
        assert!(
            !throne_sys::owns_listener(
                std::process::id(),
                (Ipv4Addr::LOCALHOST, port).into(),
                false
            )
            .unwrap_or(false)
        );
        assert!(
            TcpStream::connect_timeout(
                &(Ipv4Addr::LOCALHOST, port).into(),
                Duration::from_millis(100)
            )
            .is_err()
        );
    }
}
