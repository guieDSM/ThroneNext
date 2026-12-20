use serde_json::json;
use std::{
    net::{Ipv4Addr, TcpListener},
    path::PathBuf,
    sync::atomic::AtomicBool,
};
use throne_config::from_value;
use throne_engine::{Engines, Prepared};
use throne_model::*;
use throne_storage::Store;

#[test]
#[ignore = "requires THRONE_TEST_ENGINES"]
fn multiple_xray_members_share_a_child_and_support_switching() {
    switching("THRONE_TEST_ENGINES", "urltest");
    if std::env::var_os("THRONE_TEST_FORK").is_some() {
        switching("THRONE_TEST_FORK", "throne");
    }
}

fn switching(directory: &str, mode: &str) {
    let store = Store::memory().unwrap();
    store.defaults().unwrap();
    let group = store.groups().unwrap()[0].id;
    // No DNS or external traffic. The HTTP proxies refuse CONNECT requests
    // inside the test process, including the selector's initial URL test.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let cancel = AtomicBool::new(false);
    let mut members = Vec::new();
    for index in 0..3 {
        let p = from_value(json!({"protocol":"http","tag":format!("node-{index}"),
            "settings":{"servers":[{"address":"127.0.0.1","port":port}]}}))
        .unwrap();
        members.push(store.save_profile(None, group, p).unwrap());
    }
    let selector=from_value(json!({"type":"autoselector","mode":mode,"gid":group,"test_url":"https://fixture.invalid/","pinned_id":members[1],"balance":mode=="throne"})).unwrap();
    let id = store.save_profile(None, group, selector).unwrap();
    let prepared = Prepared::new(
        &store,
        &Settings {
            mixed_port: 0,
            ..Default::default()
        },
        &Start {
            profile_id: id,
            ..Default::default()
        },
        &Route {
            name: "test".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let root = PathBuf::from(std::env::var_os(directory).unwrap());
    let engines = Engines::new(&root).unwrap();
    let handle = std::thread::spawn(move || {
        use std::io::{Read, Write};
        for mut stream in listener.incoming().flatten() {
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            let mut buf = [0; 4096];
            if stream.read(&mut buf).is_ok_and(|n| n == 0) {
                break;
            }
            let _ = stream.write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    let mut running = engines.start(prepared, &cancel).unwrap();
    assert_eq!(running.process_count(), 2);
    let info = running.selector().unwrap();
    assert_eq!(info.active_id, Some(members[1]));
    assert_eq!(info.pinned_id, Some(members[1]));
    assert_eq!(info.selected, format!("member-{}", members[1]));
    assert_eq!(info.members.len(), 4);
    assert_eq!(running.select(10000), Err(Error::NotFound));
    running.select(members[2]).unwrap();
    assert_eq!(
        running.selector().unwrap().selected,
        format!("member-{}", members[2])
    );
    running.select(-1).unwrap();
    assert_eq!(running.selector().unwrap().selected, "automatic");
    running.recheck("https://fixture.invalid/", 3000).unwrap();
    drop(running);
    drop(std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap());
    handle.join().unwrap();
}
