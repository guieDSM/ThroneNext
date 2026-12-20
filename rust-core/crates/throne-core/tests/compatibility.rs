//! Real engine acceptance of generated configurations. Check mode only, no
//! connections to servers and no changes to system proxy, DNS or routes.
use std::{path::PathBuf, sync::atomic::AtomicBool};
use throne_config::Catalog;
use throne_engine::{Engines, Prepared};
use throne_model::*;

struct Fixture(Profile);
impl Catalog for Fixture {
    fn profile(&self, _: Id) -> Result<(Id, Profile)> {
        Ok((1, self.0.clone()))
    }
    fn group(&self, _: Id) -> Result<Group> {
        Ok(Group::default())
    }
    fn members(&self, _: Id) -> Result<Vec<ProfileInfo>> {
        Err(Error::Unsupported)
    }
}

fn check(directory: &str, links: &[&str]) {
    let root = PathBuf::from(std::env::var_os(directory).expect("engine directory missing"));
    let tmp = tempfile::tempdir().unwrap();
    let state = throne_sys::StateDir::open(tmp.path()).unwrap();
    let engines = Engines::new(&root).unwrap().with_state(state);
    let settings = Settings {
        mixed_port: 0,
        ..Settings::default()
    };
    let start = Start {
        profile_id: 1,
        ..Start::default()
    };
    let route = Route {
        name: "test".into(),
        ..Route::default()
    };
    let mut failed = vec![];
    for link in links {
        let raw = link
            .replace("UUID", "7ce3cc58-bd16-44d9-91e1-df320dda6d79")
            .replace("KEY", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=");
        let profile = throne_subscription::parse_link(&raw).unwrap();
        let kind = profile.kind;
        let config = Prepared::new(&Fixture(profile), &settings, &start, &route).unwrap();
        if let Err(error) = engines.check(&config, &AtomicBool::new(false)) {
            failed.push((kind, error));
        }
    }
    assert!(failed.is_empty(), "engine rejected {failed:?}");
}

#[test]
#[ignore = "requires THRONE_TEST_ENGINES with sing-box 1.13 and Xray"]
fn upstream_engines_accept_link_plans() {
    check(
        "THRONE_TEST_ENGINES",
        &[
            "socks5://user:fixture@node.example:1080",
            "https://user:fixture@node.example:443",
            "ss://aes-256-gcm:fixture@node.example:443",
            "trojan://fixture@node.example:443?type=ws&path=%2F",
            "trojan://fixture@node.example:443?tls_tricks=false&tls_fragment=true&reuse_addr=true&inet4_bind_address=127.0.0.1",
            "vless://UUID@node.example:443?security=tls&type=grpc&serviceName=test",
            "vless://UUID@node.example:443?security=tls&type=xhttp&path=%2F",
            "vmess://UUID@node.example:443?security=tls&alterId=0",
            "hysteria://node.example:443?upmbps=10&downmbps=10&auth=fixture",
            "hy2://fixture@node.example:443?obfs=salamander&obfs-password=fixture",
            "tuic://UUID:fixture@node.example:8443?congestion_control=bbr",
            "anytls://fixture@node.example:443",
            "naive+https://user:fixture@node.example:443",
            "shadowtls://:fixture@node.example:443?version=3&sni=server.example",
            "ssh://user:fixture@node.example:22",
            "wg://node.example:51820?private_key=KEY&public_key=KEY&local_address=10.0.0.2%2F32&workers=1",
            "ts://tailscale?ephemeral=true&auth_key=fixture",
        ],
    );
    if std::env::var_os("THRONE_TEST_FORK").is_none() {
        eprintln!("THRONE_TEST_FORK absent, skipping fork extensions");
        return;
    }
    check(
        "THRONE_TEST_FORK",
        &[
            "mierus://user:fixture@node.example?port=443&protocol=TCP",
            "juicity://UUID:fixture@node.example:443",
            "trojan://fixture@node.example:443?tls_tricks=true&ech_enabled=true&ech_server_name=ech.example",
            "tt://user:fixture@node.example:443?health_check=true",
            "wg://node.example:51820?private_key=KEY&public_key=KEY&local_address=10.0.0.2%2F32&jc=2",
        ],
    );
}
