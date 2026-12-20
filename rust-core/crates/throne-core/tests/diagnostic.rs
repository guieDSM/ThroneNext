use serde_json::json;
use std::{
    io::Read,
    net::{Ipv4Addr, TcpListener},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use throne_config::from_value;
use throne_engine::{Engines, prepare_probe};
use throne_model::*;
use throne_storage::Store;

#[test]
#[ignore = "requires THRONE_TEST_ENGINES"]
fn authenticated_probe_cancels_while_proxy_is_holding_the_request() {
    let local = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = local.local_addr().unwrap().port();
    local.set_nonblocking(true).unwrap();
    let store = Store::memory().unwrap();
    store.defaults().unwrap();
    let gid = store.groups().unwrap()[0].id;
    let profile =
        from_value(json!({"type":"http","server":"127.0.0.1","server_port":port})).unwrap();
    let id = store.save_profile(None, gid, profile).unwrap();
    let settings = Settings {
        test_timeout_ms: 60000,
        test_url: "https://fixture.invalid/".into(),
        ..Default::default()
    };
    let plan = prepare_probe(&store, id, TestKind::Url, None, &settings).unwrap();
    let root = PathBuf::from(std::env::var_os("THRONE_TEST_ENGINES").unwrap());
    let engines = Engines::new(&root).unwrap();
    let flag = Arc::new(AtomicBool::new(false));
    let run = flag.clone();
    let test = std::thread::spawn(move || plan.run(&engines, &run));
    let until = Instant::now() + Duration::from_secs(12);
    let mut remote = loop {
        if let Ok((stream, _)) = local.accept() {
            break stream;
        }
        if test.is_finished() {
            panic!(
                "probe failed before reaching local proxy: {:?}",
                test.join().unwrap().error
            );
        }
        if Instant::now() > until {
            flag.store(true, Ordering::Release);
            panic!("proxy did not receive CONNECT");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    remote
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") && bytes.len() < 2048 {
        let mut buf = [0; 128];
        let n = remote.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    let request = std::str::from_utf8(&bytes).unwrap().to_lowercase();
    assert!(request.starts_with("connect fixture.invalid:443"));
    assert!(!request.contains("proxy-authorization"));
    let now = Instant::now();
    flag.store(true, Ordering::Release);
    assert_eq!(test.join().unwrap().error, Some(Error::Cancelled));
    assert!(now.elapsed() < Duration::from_secs(3));
    assert!(!matches!(remote.read(&mut [0; 1]), Ok(1)));
}
