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
