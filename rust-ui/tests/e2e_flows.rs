//! End-to-end flows driving `rust-ui`'s real `Store` and `Backend::Process`
//! against a live `throne-core` executable without external internet access.
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use throne_ui::{
    core_client::{Backend, Client, Command as Op, Event, Reply, Topic, dto::*},
    forms::{Composite, GroupForm, ProfileForm},
    journal::Journal,
    model::{Entry, Level},
    routes::{Document, Target as Match},
    state::{Effect, Phase, Purpose, Store},
    validation::{self, Issue},
};

struct Harness {
    store: Store,
    client: Option<Client>,
}

impl Harness {
    fn open(backend: Backend) -> Self {
        let mut store = Store::default();
        let client = backend.open(|| {}).expect("spawn core");
        store.start();
        let mut harness = Self {
            store,
            client: Some(client),
        };
        harness.wait_until(Duration::from_secs(15), |s| {
            s.link.ready() && s.ready_settings && s.catalog_version > 0 && !s.loading()
        });
        harness
    }

    fn pump_once(&mut self) {
        if let Some(client) = self.client.as_mut() {
            self.store.pump(client);
        }
        if self.store.link.phase == Phase::Offline {
            self.client = None;
        }
    }

    fn wait_until(&mut self, timeout: Duration, mut pred: impl FnMut(&Store) -> bool) {
        let deadline = Instant::now() + timeout;
        while !pred(&self.store) {
            assert!(
                Instant::now() < deadline,
                "timeout waiting for store: phase={:?}, issue={:?}, last_code={:?}, loading={}",
                self.store.link.phase,
                self.store.issue,
                self.store.last_code,
                self.store.loading(),
            );
            self.pump_once();
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn call(&mut self, op: Op, purpose: Purpose) -> Reply {
        let token = self.store.queue(op, purpose);
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            self.pump_once();
            while let Some(effect) = self.store.effects.pop_front() {
                match effect {
                    Effect::Reply(id, p, reply) if id == token && p == purpose => {
                        return reply;
                    }
                    Effect::Failed(id, p, issue) if id == token && p == purpose => {
                        panic!(
                            "command {purpose:?} failed unexpectedly with {issue:?} ({:?})",
                            self.store.last_code
                        );
                    }
                    Effect::End => panic!("core exited unexpectedly"),
                    _ => {}
                }
            }
            assert!(
                self.store.link.phase != Phase::Offline,
                "core went offline while waiting for {purpose:?}: {:?}",
                self.store.issue
            );
            assert!(
                Instant::now() < deadline,
                "timeout waiting for reply to {purpose:?}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn call_expect_err(&mut self, op: Op, purpose: Purpose) -> Issue {
        let token = self.store.queue(op, purpose);
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            self.pump_once();
            while let Some(effect) = self.store.effects.pop_front() {
                match effect {
                    Effect::Failed(id, p, issue) if id == token && p == purpose => {
                        return issue;
                    }
                    Effect::Reply(id, p, _) if id == token && p == purpose => {
                        panic!("expected error for {purpose:?}, got success");
                    }
                    Effect::End => panic!("core exited unexpectedly"),
                    _ => {}
                }
            }
            assert!(
                self.store.link.phase != Phase::Offline,
                "core went offline unexpectedly: {:?}",
                self.store.issue
            );
            assert!(
                Instant::now() < deadline,
                "timeout waiting for error to {purpose:?}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn refresh_catalog(&mut self) {
        let prev = self.store.catalog_version;
        self.store.refresh();
        self.wait_until(Duration::from_secs(15), |s| {
            s.catalog_version > prev && !s.loading()
        });
    }

    fn refresh_settings(&mut self) {
        self.store.ready_settings = false;
        self.store.queue(Op::Settings {}, Purpose::Settings);
        self.wait_until(Duration::from_secs(15), |s| s.ready_settings);
    }

    fn shutdown(mut self) {
        self.store.shutdown();
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut saw_end = false;
        while !saw_end {
            self.pump_once();
            while let Some(effect) = self.store.effects.pop_front() {
                if matches!(effect, Effect::End) {
                    saw_end = true;
                }
            }
            if saw_end {
                break;
            }
            assert!(
                self.store.link.phase != Phase::Offline,
                "unclean shutdown: {:?}",
                self.store.issue
            );
            assert!(Instant::now() < deadline, "timeout waiting for shutdown");
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(self.client);
    }
}

fn core_backend() -> (tempfile::TempDir, Backend) {
    let executable =
        PathBuf::from(std::env::var_os("THRONE_TEST_CORE").expect("set THRONE_TEST_CORE"));
    let base = std::env::temp_dir();
    let dir = tempfile::Builder::new()
        .prefix("throne-ui-e2e-")
        .tempdir_in(base)
        .expect("create temp dir");
    let backend = Backend::Process {
        executable,
        data_dir: Some(dir.path().to_path_buf()),
        engine_dir: Some(dir.path().join("empty-engines")),
    };
    (dir, backend)
}

#[test]
#[ignore = "set THRONE_TEST_CORE to the absolute path of a trusted throne-core executable"]
fn e2e_01_catalog_groups_profiles_and_persistence() {
    let (dir, backend) = core_backend();
    let mut h = Harness::open(backend.clone());
    let initial_group = h.store.groups[0].id;

    // Create two new groups.
    let mut g_form = GroupForm::default();
    g_form.group.name = "Imported Links".into();
    let Reply::Id(group_a) = h.call(
        Op::SaveGroup {
            id: None,
            group: g_form.build().unwrap(),
        },
        Purpose::SaveGroup,
    ) else {
        panic!("expected group id")
    };
    g_form.group.name = "Destination".into();
    let Reply::Id(group_b) = h.call(
        Op::SaveGroup {
            id: None,
            group: g_form.build().unwrap(),
        },
        Purpose::SaveGroup,
    ) else {
        panic!("expected group id")
    };
    let Reply::Id(group_tmp) = h.call(
        Op::SaveGroup {
            id: None,
            group: Group {
                name: "Temp".into(),
                ..Default::default()
            },
        },
        Purpose::SaveGroup,
    ) else {
        panic!("expected group id")
    };

    // Rename Temp -> Renamed and delete it cleanly while empty.
    h.call(
        Op::SaveGroup {
            id: Some(group_tmp),
            group: Group {
                name: "Renamed".into(),
                ..Default::default()
            },
        },
        Purpose::SaveGroup,
    );
    h.refresh_catalog();
    assert_eq!(h.store.group(group_tmp).unwrap().name, "Renamed");
    h.call(Op::DeleteGroup { id: group_tmp }, Purpose::Mutate);

    // Import VLESS, VMess, Trojan, Shadowsocks, and WireGuard share links.
    let uuid = "d1260753-5128-41d5-bf12-7f874b783b92";
    let wg_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let links = [
        format!("vless://{uuid}@vless.example.org:443?security=tls&sni=vless.example.org#VLESS-Node"),
        format!("vmess://{uuid}@vmess.example.org:8080?type=ws&path=%2F#VMess-Node"),
        "trojan://pass1234@trojan.example.org:443?sni=trojan.example.org#Trojan-Node".into(),
        "ss://aes-256-gcm:sspass@ss.example.org:8443#SS-Node".into(),
        format!(
            "wg://wg.example.org:51820?private_key={wg_key}&public_key={wg_key}&local_address=10.0.0.2%2F32#WG-Node"
        ),
    ]
    .join("\n");
    let data = Secret(links);

    let Reply::Preview(preview) =
        h.call(Op::PreviewImport { data: data.clone() }, Purpose::Preview)
    else {
        panic!("expected preview")
    };
    assert_eq!(preview.len(), 5);
    let kinds: Vec<_> = preview.iter().map(|p| p.kind).collect();
    assert_eq!(
        kinds,
        vec![
            Protocol::Vless,
            Protocol::Vmess,
            Protocol::Trojan,
            Protocol::Shadowsocks,
            Protocol::Wireguard,
        ]
    );

    let Reply::Changes(added) = h.call(
        Op::Import {
            group_id: group_a,
            data,
            replace: false,
        },
        Purpose::SaveProfile,
    ) else {
        panic!("expected import changes")
    };
    assert_eq!(added.added.len(), 5);
    h.refresh_catalog();

    // XUI-11: verify DeleteGroup returns Conflict on a non-empty group and Missing on an unknown ID.
    // Requires the Wave 4A/5A delete_group guard in throne-core (base commit 34e9ae4 still has ON DELETE CASCADE).
    assert_eq!(h.store.group(group_a).unwrap().count, 5);
    let err_non_empty = h.call_expect_err(Op::DeleteGroup { id: group_a }, Purpose::Mutate);
    assert_eq!(err_non_empty, Issue::Conflict);
    let err = h.call_expect_err(Op::DeleteGroup { id: 999_999 }, Purpose::Mutate);
    assert_eq!(err, Issue::Missing);
    assert!(h.store.link.ready());

    // Edit one profile (VLESS), duplicate Trojan, move SS to group_b.
    let vless_id = added.added[0];
    let trojan_id = added.added[2];
    let ss_id = added.added[3];

    let Reply::Profile(vless_profile) = h.call(
        Op::GetProfile { id: vless_id },
        Purpose::EditProfile(vless_id, false),
    ) else {
        panic!("expected profile")
    };
    let mut form = ProfileForm::from_profile(Some(vless_id), group_a, vless_profile);
    form.name = "VLESS-Edited".into();
    form.sni = "cdn.example.org".into();
    h.call(
        Op::SaveProfile {
            id: Some(vless_id),
            group_id: group_a,
            profile: form.build().unwrap(),
        },
        Purpose::SaveProfile,
    );

    let Reply::Changes(copied) = h.call(
        Op::CopyProfiles {
            ids: vec![trojan_id],
            group_id: group_a,
        },
        Purpose::SaveProfile,
    ) else {
        panic!("expected copy")
    };
    assert_eq!(copied.added.len(), 1);
    let dup_id = copied.added[0];

    h.call(
        Op::MoveProfiles {
            ids: vec![ss_id],
            group_id: group_b,
        },
        Purpose::Mutate,
    );
    h.call(
        Op::OrderGroups {
            ids: vec![group_b, group_a, initial_group],
        },
        Purpose::Mutate,
    );
    h.shutdown();

    // Reopen core and verify persistence.
    let h2 = Harness::open(backend);
    assert_eq!(h2.store.groups.len(), 3);
    assert_eq!(h2.store.groups[0].id, group_b);
    assert_eq!(h2.store.groups[1].id, group_a);
    assert!(h2.store.group(group_tmp).is_none());
    assert_eq!(h2.store.profile(vless_id).unwrap().name, "VLESS-Edited");
    assert_eq!(h2.store.profile(ss_id).unwrap().group, group_b);
    assert_eq!(h2.store.profile(dup_id).unwrap().group, group_a);
    assert_eq!(h2.store.profiles.len(), 6);
    h2.shutdown();
    dir.close().expect("core released database");
}

#[test]
#[ignore = "set THRONE_TEST_CORE to the absolute path of a trusted throne-core executable"]
fn e2e_02_routes_exceptions_explain_and_locked_raw_route() {
    let (dir, backend) = core_backend();
    let mut h = Harness::open(backend);

    // Create, edit, and populate a mutable route.
    let Reply::Id(route_id) = h.call(
        Op::SaveRoute {
            id: None,
            route: Box::new(Route {
                name: "Work".into(),
                ..Default::default()
            }),
        },
        Purpose::SaveRoute,
    ) else {
        panic!("expected route id")
    };
    let domain = Match::site("https://docs.example.org/path?token=hide").unwrap();
    let net = Match::site("192.0.2.0/24").unwrap();
    let app = Match::Process("browser.exe".into());
    let entries = vec![domain.line(), net.line(), app.line()];

    h.call(
        Op::Exceptions {
            route_ids: vec![route_id],
            entries: entries.clone(),
            remove: false,
        },
        Purpose::Mutate,
    );

    // Explain probes confirm direct routing for all three exception kinds and default proxy otherwise.
    for probe in [domain.probe(), net.probe(), app.probe()] {
        let Reply::Decision(dec) = h.call(
            Op::Explain {
                route_id,
                probe: Box::new(probe),
            },
            Purpose::Explain,
        ) else {
            panic!("expected explain decision")
        };
        assert_eq!(dec.target, Some(Target::DIRECT));
    }
    let Reply::Decision(unmatched) = h.call(
        Op::Explain {
            route_id,
            probe: Box::new(Match::Domain("other.example.net".into()).probe()),
        },
        Purpose::Explain,
    ) else {
        panic!("expected explain decision")
    };
    assert_eq!(unmatched.target, Some(Target::PROXY));

    // Edit route name and remove exceptions.
    let Reply::Route(mut work_route) =
        h.call(Op::GetRoute { id: route_id }, Purpose::LoadRoute(route_id))
    else {
        panic!("expected route")
    };
    assert_eq!(work_route.rules.len(), 3);
    work_route.name = "Work Updated".into();
    h.call(
        Op::SaveRoute {
            id: Some(route_id),
            route: work_route,
        },
        Purpose::SaveRoute,
    );
    h.call(
        Op::Exceptions {
            route_ids: vec![route_id],
            entries,
            remove: true,
        },
        Purpose::Mutate,
    );
    let Reply::Route(after_rm) =
        h.call(Op::GetRoute { id: route_id }, Purpose::LoadRoute(route_id))
    else {
        panic!("expected route")
    };
    assert_eq!(after_rm.name, "Work Updated");
    assert!(after_rm.rules.is_empty());

    // Delete unlocked route.
    h.call(Op::DeleteRoute { id: route_id }, Purpose::Mutate);

    // Import a locked raw route (`prevent_modifications: true`).
    let locked_json = r#"{"kind":"throne-route-profile","v":1,"name":"Locked Corporate","raw":true,"prevent_modifications":true,"route":{"final":"proxy","rules":[{"domain_suffix":["corp.example.org"],"action":"route","outbound":"direct"}]}}"#;
    let doc = Document::parse(locked_json, "Locked").unwrap();
    assert!(doc.locked());
    let Reply::Id(locked_id) = h.call(
        Op::ImportRoute {
            data: Secret(doc.link()),
        },
        Purpose::SaveRoute,
    ) else {
        panic!("expected locked route id")
    };

    // Attempting to inject an exception into a locked raw route must fail cleanly.
    let err = h.call_expect_err(
        Op::Exceptions {
            route_ids: vec![locked_id],
            entries: vec![Match::site("bypass.example.com").unwrap().line()],
            remove: false,
        },
        Purpose::Mutate,
    );
    assert!(
        matches!(err, Issue::Conflict | Issue::Permission),
        "unexpected error for locked route exception: {err:?}"
    );
    assert!(h.store.link.ready());
    assert_eq!(h.store.issue, Some(err));

    // Verify locked route was not modified.
    let Reply::Route(still_locked) = h.call(
        Op::GetRoute { id: locked_id },
        Purpose::LoadRoute(locked_id),
    ) else {
        panic!("expected route")
    };
    assert!(still_locked.prevent_modifications);
    assert_eq!(still_locked.rules.len(), 1);

    h.shutdown();
    dir.close().expect("core released database");
}

#[test]
#[ignore = "set THRONE_TEST_CORE to the absolute path of a trusted throne-core executable"]
fn e2e_03_settings_tls_dns_tun_chain_and_autoselector() {
    let (dir, backend) = core_backend();
    let mut h = Harness::open(backend.clone());
    let group_id = h.store.groups[0].id;

    // Configure every settings tab and validate with UI validator first.
    let mut settings = h.store.settings.clone();
    settings.mixed_enabled = true;
    settings.mixed_port = 2088;
    settings.mixed_auth = Some(MixedAuth {
        username: Secret("alice".into()),
        password: Secret("fixture-pw-99".into()),
    });
    settings.bypass = vec!["<local>".into(), "intranet.example.org".into()];
    settings.dns.direct = "1.1.1.1".into();
    settings.dns.remote = "https://8.8.8.8/dns-query".into();
    settings.dns.strategy = DnsStrategy::PreferIpv4;
    settings.dns.final_server = DnsFinal::Remote;
    settings.dns.route_rules = true;
    settings.dns.cache_capacity = 4096;
    settings.dns.disable_expire = true;
    settings.dns.reverse_mapping = true;
    settings.dns.fake_ip = true;
    settings.dns.listen_port = Some(5353);
    settings.dns.answers = vec![DnsAnswer {
        selectors: vec!["domain:app.example.org".into()],
        ipv4: Some("192.0.2.10".parse().unwrap()),
        ipv6: Some("2001:db8::10".parse().unwrap()),
    }];
    settings.tun = Tun {
        ipv4: "172.28.0.1/24".into(),
        ipv6: Some("fd00:1234::1/64".into()),
        stack: Stack::Mixed,
        mtu: 1400,
        strict: true,
        bypass_private: true,
        bypass_direct: true,
        auto_redirect: false,
    };
    settings.mozilla_certs = true;
    settings.tls = TlsDefaults {
        fingerprint: Some("firefox".into()),
        fragment: true,
        mixedcase_sni: true,
        custom_fragment: Some(CustomFragment {
            size_bytes: [16, 128],
            sleep_ms: [1, 20],
        }),
    };
    settings.refresh_minutes = 180;
    settings.route_refresh_minutes = 240;
    settings.test_url = "https://example.org/generate_204".into();
    settings.test_concurrency = 6;
    settings.test_timeout_ms = 5000;
    settings.retention_days = 90;
    settings.stats = true;
    settings.ntp = Some(Ntp {
        server: "time.example.org".into(),
        port: 123,
        interval_secs: 900,
        via_proxy: true,
    });
    validation::settings(&settings).unwrap();
    h.call(
        Op::SetSettings {
            settings: Box::new(settings.clone()),
        },
        Purpose::SaveSettings,
    );
    h.refresh_settings();

    // Create two regular profiles, a Chain profile, and an AutoSelector profile.
    let mut hop1 = ProfileForm::new(group_id, Protocol::Socks);
    hop1.name = "DE-Entry".into();
    hop1.server = "de.example.org".into();
    let Reply::Id(hop1_id) = h.call(
        Op::SaveProfile {
            id: None,
            group_id,
            profile: hop1.build().unwrap(),
        },
        Purpose::SaveProfile,
    ) else {
        panic!("hop1")
    };

    let mut hop2 = ProfileForm::new(group_id, Protocol::Trojan);
    hop2.name = "FI-Exit".into();
    hop2.server = "fi.example.org".into();
    hop2.password = Secret("fixture-exit-pw".into());
    let Reply::Id(hop2_id) = h.call(
        Op::SaveProfile {
            id: None,
            group_id,
            profile: hop2.build().unwrap(),
        },
        Purpose::SaveProfile,
    ) else {
        panic!("hop2")
    };

    let mut chain = ProfileForm::new(group_id, Protocol::Chain);
    chain.name = "DE->FI Chain".into();
    chain.composite = Some(Composite::Chain(vec![hop1_id, hop2_id]));
    let Reply::Id(chain_id) = h.call(
        Op::SaveProfile {
            id: None,
            group_id,
            profile: chain.build().unwrap(),
        },
        Purpose::SaveProfile,
    ) else {
        panic!("chain")
    };

    let mut selector = ProfileForm::new(group_id, Protocol::Autoselector);
    selector.name = "Auto EU".into();
    if let Some(Composite::Selector(opts)) = &mut selector.composite {
        opts.gid = group_id;
        opts.name_filter = "^(DE|FI)-".into();
        opts.pool_cap = 10;
        opts.build_limit = 5;
        opts.interval_sec = 60;
    }
    let Reply::Id(selector_id) = h.call(
        Op::SaveProfile {
            id: None,
            group_id,
            profile: selector.build().unwrap(),
        },
        Purpose::SaveProfile,
    ) else {
        panic!("selector")
    };

    // Inspect selector plan: both hops included, chain/selector rejected.
    let Reply::SelectorPlan(plan) = h.call(
        Op::SelectorPlan {
            profile_id: selector_id,
        },
        Purpose::Selection,
    ) else {
        panic!("selector plan")
    };
    assert!(plan.built.contains(&hop1_id) && plan.built.contains(&hop2_id));
    assert!(!plan.built.contains(&chain_id) && !plan.built.contains(&selector_id));

    h.shutdown();

    // Restart and confirm full round-trip persistence.
    let mut h2 = Harness::open(backend);
    assert_eq!(h2.store.settings.mixed_port, 2088);
    assert_eq!(h2.store.settings.mixed_auth, settings.mixed_auth);
    assert_eq!(h2.store.settings.bypass, settings.bypass);
    assert_eq!(h2.store.settings.dns, settings.dns);
    assert_eq!(h2.store.settings.tun, settings.tun);
    assert_eq!(h2.store.settings.tls, settings.tls);
    assert_eq!(h2.store.settings.ntp, settings.ntp);
    assert_eq!(h2.store.settings.retention_days, 90);
    let Reply::Profile(saved_chain) = h2.call(
        Op::GetProfile { id: chain_id },
        Purpose::EditProfile(chain_id, false),
    ) else {
        panic!("chain")
    };
    assert_eq!(
        saved_chain.settings["list"],
        serde_json::json!([hop1_id, hop2_id])
    );
    h2.shutdown();
    dir.close().expect("core released database");
}

#[test]
#[ignore = "set THRONE_TEST_CORE to the absolute path of a trusted throne-core executable"]
fn e2e_04_backups_selective_restore_and_undo() {
    let (dir, backend) = core_backend();
    let mut h = Harness::open(backend);
    let group_id = h.store.groups[0].id;

    // Seed initial state across multiple backup parts.
    let mut s1 = h.store.settings.clone();
    s1.retention_days = 45;
    h.call(
        Op::SetSettings {
            settings: Box::new(s1),
        },
        Purpose::SaveSettings,
    );

    let Reply::Id(otp_id) = h.call(
        Op::OtpSave {
            id: None,
            entry: Otp {
                name: "BackupTest".into(),
                issuer: "example.org".into(),
                secret: Secret("JBSWY3DPEHPK3PXP".into()),
                ..Default::default()
            },
        },
        Purpose::OtpMutation,
    ) else {
        panic!("otp")
    };

    let Reply::Backup(snap_b1) = h.call(Op::Backup {}, Purpose::Backup) else {
        panic!("backup")
    };
    assert!(snap_b1.bytes > 0);

    // Mutate settings, catalog, and delete OTP.
    let mut s2 = h.store.settings.clone();
    s2.retention_days = 120;
    h.call(
        Op::SetSettings {
            settings: Box::new(s2),
        },
        Purpose::SaveSettings,
    );
    let mut p_form = ProfileForm::new(group_id, Protocol::Socks);
    p_form.name = "AddedAfterBackup".into();
    p_form.server = "after.example.org".into();
    let Reply::Id(extra_profile) = h.call(
        Op::SaveProfile {
            id: None,
            group_id,
            profile: p_form.build().unwrap(),
        },
        Purpose::SaveProfile,
    ) else {
        panic!("profile")
    };
    h.call(Op::OtpDelete { id: otp_id }, Purpose::OtpMutation);

    // Restore ONLY OTP from snap_b1; verify undo copy creation and isolation of other parts.
    let Reply::Backup(undo) = h.call(
        Op::Restore {
            at: snap_b1.at,
            parts: vec![BackupPart::Otp],
        },
        Purpose::Restore,
    ) else {
        panic!("restore")
    };
    assert_ne!(undo.at, snap_b1.at);
    let Reply::OtpList(otps) = h.call(Op::OtpList {}, Purpose::OtpList) else {
        panic!("otp list")
    };
    assert_eq!(otps.len(), 1);
    assert_eq!(otps[0].name, "BackupTest");
    h.refresh_catalog();
    h.refresh_settings();
    assert_eq!(h.store.settings.retention_days, 120);
    assert!(h.store.profile(extra_profile).is_some());

    // Roll back OTP using the automatically created undo snapshot.
    h.call(
        Op::Restore {
            at: undo.at,
            parts: vec![BackupPart::Otp],
        },
        Purpose::Restore,
    );
    let Reply::OtpList(otps_rolled_back) = h.call(Op::OtpList {}, Purpose::OtpList) else {
        panic!("otp list")
    };
    assert!(otps_rolled_back.is_empty());
    h.refresh_settings();
    assert_eq!(h.store.settings.retention_days, 120);

    // Restore ONLY Settings from snap_b1.
    h.call(
        Op::Restore {
            at: snap_b1.at,
            parts: vec![BackupPart::Settings],
        },
        Purpose::Restore,
    );
    h.refresh_settings();
    assert_eq!(h.store.settings.retention_days, 45);
    h.refresh_catalog();
    assert!(h.store.profile(extra_profile).is_some());

    let Reply::Backups(list) = h.call(Op::Backups {}, Purpose::Backups) else {
        panic!("backups list")
    };
    assert!(list.contains(&snap_b1) && list.contains(&undo));

    h.shutdown();
    dir.close().expect("core released database");
}

#[test]
#[ignore = "set THRONE_TEST_CORE to the absolute path of a trusted throne-core executable"]
fn e2e_05_otp_profiles_and_journal_secret_masking() {
    let (dir, backend) = core_backend();
    let mut h = Harness::open(backend);

    // WireGuard key generation.
    let Reply::Keys(keys) = h.call(Op::WireguardKeys {}, Purpose::Keys) else {
        panic!("wg keys")
    };
    assert!(!keys.public.is_empty() && !keys.private.0.is_empty());
    assert_eq!(format!("{:?}", keys.private), "[redacted]");

    // Create TOTP + HOTP entries, list, reorder, generate codes, export, delete, re-import.
    let totp_secret = "JBSWY3DPEHPK3PXP";
    let hotp_secret = "GEZDGNBVGY3TQOJQ";
    let Reply::Id(totp_id) = h.call(
        Op::OtpSave {
            id: None,
            entry: Otp {
                name: "Primary".into(),
                issuer: "service.example.org".into(),
                secret: Secret(totp_secret.into()),
                kind: OtpKind::Totp,
                ..Default::default()
            },
        },
        Purpose::OtpMutation,
    ) else {
        panic!("totp save")
    };
    let Reply::Id(hotp_id) = h.call(
        Op::OtpSave {
            id: None,
            entry: Otp {
                name: "Hardware".into(),
                issuer: "bank.example.org".into(),
                secret: Secret(hotp_secret.into()),
                kind: OtpKind::Hotp,
                counter: 1,
                ..Default::default()
            },
        },
        Purpose::OtpMutation,
    ) else {
        panic!("hotp save")
    };

    h.call(
        Op::OrderOtp {
            ids: vec![hotp_id, totp_id],
        },
        Purpose::OtpMutation,
    );
    let Reply::OtpList(list) = h.call(Op::OtpList {}, Purpose::OtpList) else {
        panic!("otp list")
    };
    assert_eq!(
        list.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![hotp_id, totp_id]
    );

    let Reply::Code(totp_code) = h.call(Op::OtpCode { id: totp_id }, Purpose::OtpCode(totp_id))
    else {
        panic!("totp code")
    };
    assert_eq!(totp_code.code.0.len(), 6);
    assert!(totp_code.remaining.is_some());
    assert_eq!(format!("{:?}", totp_code.code), "[redacted]");

    let Reply::Code(hotp_code) = h.call(Op::OtpCode { id: hotp_id }, Purpose::OtpCode(hotp_id))
    else {
        panic!("hotp code")
    };
    assert_eq!(hotp_code.code.0.len(), 6);
    assert!(hotp_code.remaining.is_none());

    let Reply::Export(exported) = h.call(
        Op::OtpExportBatch {
            ids: vec![totp_id, hotp_id],
            format: OtpFormat::Links,
        },
        Purpose::ExportProfile,
    ) else {
        panic!("otp export")
    };
    h.call(Op::OtpDelete { id: totp_id }, Purpose::OtpMutation);
    h.call(Op::OtpDelete { id: hotp_id }, Purpose::OtpMutation);
    let Reply::Ids(reimported) = h.call(
        Op::OtpImportBatch {
            data: exported.clone(),
        },
        Purpose::OtpMutation,
    ) else {
        panic!("otp reimport")
    };
    assert_eq!(reimported.len(), 2);

    // Ensure none of the sensitive strings can leak through Journal.
    let mut journal = Journal::new(64);
    for msg in [
        exported.0.clone(),
        format!("otpauth://totp/Primary?secret={totp_secret}"),
        format!("otp={}", totp_code.code.0),
        format!("PrivateKey={}", keys.private.0),
        "vless://550e8400-e29b-41d4-a716-446655440000@node.example:443#n".into(),
        "Authorization: Bearer topsecretbearer123".into(),
    ] {
        journal.push(Entry {
            time: 1,
            level: Level::Warn,
            message: msg,
        });
    }
    let dumped = journal.export();
    for secret in [
        totp_secret,
        hotp_secret,
        keys.private.0.as_str(),
        totp_code.code.0.as_str(),
        "550e8400",
        "topsecretbearer123",
    ] {
        assert!(
            !dumped.contains(secret),
            "secret leaked into journal: {secret}"
        );
    }

    h.shutdown();
    dir.close().expect("core released database");
}

#[cfg(windows)]
fn kill_child_core(data_dir: &std::path::Path) {
    let needle = data_dir.to_string_lossy().replace('\'', "''");
    let pid = std::process::id();
    let script = format!(
        "$p = Get-CimInstance Win32_Process -Filter \"ParentProcessId={pid}\" | Where-Object {{ $_.CommandLine -like '*{needle}*' }} | Select-Object -First 1; if (-not $p) {{ throw 'child core not found' }}; Stop-Process -Id $p.ProcessId -Force"
    );
    let status = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &script])
        .status()
        .expect("invoke powershell to kill child core");
    assert!(status.success(), "failed to kill child core");
}

#[cfg(unix)]
fn kill_child_core(data_dir: &std::path::Path) {
    let status = std::process::Command::new("pkill")
        .args(["-9", "-f", &data_dir.to_string_lossy()])
        .status()
        .expect("invoke pkill");
    assert!(status.success(), "failed to kill child core");
}

#[test]
#[ignore = "set THRONE_TEST_CORE to the absolute path of a trusted throne-core executable"]
fn e2e_06_abrupt_core_exit_transitions_offline_and_clean_reopen() {
    let (dir, backend) = core_backend();
    let mut h = Harness::open(backend.clone());

    // Queue a harmless request? First verify abrupt death while idle transitions to Offline promptly.
    kill_child_core(dir.path());
    h.wait_until(Duration::from_secs(10), |s| s.link.phase == Phase::Offline);
    assert!(matches!(
        h.store.issue,
        Some(Issue::CoreExit | Issue::Offline | Issue::Protocol)
    ));
    assert!(h.store.jobs.is_empty());

    // Calling shutdown() while already Offline emits Effect::End cleanly without hanging.
    h.store.shutdown();
    assert!(matches!(h.store.effects.pop_back(), Some(Effect::End)));
    drop(h);

    // Reopen cleanly on the exact same data_dir, confirming no stale lock or corruption.
    let mut h2 = Harness::open(backend);
    assert!(h2.store.link.ready());
    assert_eq!(h2.store.link.runtime.profile_id, None);
    let Reply::Backups(_) = h2.call(Op::Backups {}, Purpose::Backups) else {
        panic!("expected backups reply after reopen")
    };
    let _ = Event::Catalog; // keep import tidy for future extensions
    h2.shutdown();
    dir.close().expect("core released database");
}

struct LoopbackHttpTarget {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackHttpTarget {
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

impl Drop for LoopbackHttpTarget {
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

struct LoopbackSocks5Upstream {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackSocks5Upstream {
    fn start(expected_user: &str, expected_pass: &str) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind socks5");
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let h_hits = hits.clone();
        let h_stop = stop.clone();
        let user = expected_user.to_owned();
        let pass = expected_pass.to_owned();
        let handle = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if h_stop.load(Ordering::Acquire) {
                    break;
                }
                let hits = h_hits.clone();
                let user = user.clone();
                let pass = pass.clone();
                thread::spawn(move || {
                    let _ = handle_socks5(stream, &user, &pass, &hits);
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

impl Drop for LoopbackSocks5Upstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_socks5(
    mut client: TcpStream,
    expected_user: &str,
    expected_pass: &str,
    hits: &AtomicUsize,
) -> std::io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting)?;
    if greeting[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    client.read_exact(&mut methods)?;
    if !methods.contains(&0x02) {
        client.write_all(&[0x05, 0xff])?;
        return Ok(());
    }
    client.write_all(&[0x05, 0x02])?;

    // RFC 1929 username/password auth.
    let mut ver_ulen = [0u8; 2];
    client.read_exact(&mut ver_ulen)?;
    if ver_ulen[0] != 0x01 {
        return Ok(());
    }
    let mut ubuf = vec![0u8; ver_ulen[1] as usize];
    client.read_exact(&mut ubuf)?;
    let mut plen = [0u8; 1];
    client.read_exact(&mut plen)?;
    let mut pbuf = vec![0u8; plen[0] as usize];
    client.read_exact(&mut pbuf)?;
    if ubuf != expected_user.as_bytes() || pbuf != expected_pass.as_bytes() {
        client.write_all(&[0x01, 0x01])?;
        return Ok(());
    }
    client.write_all(&[0x01, 0x00])?;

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
            SocketAddr::from((
                Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]),
                u16::from_be_bytes([buf[4], buf[5]]),
            ))
        }
        0x04 => {
            let mut buf = [0u8; 18];
            client.read_exact(&mut buf)?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            SocketAddr::from((
                Ipv6Addr::from(octets),
                u16::from_be_bytes([buf[16], buf[17]]),
            ))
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
    let upstream = TcpStream::connect_timeout(&target, Duration::from_secs(5))?;
    hits.fetch_add(1, Ordering::AcqRel);
    client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])?;
    client.set_read_timeout(None)?;
    relay_bidirectional(client, upstream);
    Ok(())
}

fn http_get_via_mixed(mixed_port: u16, target_port: u16, path: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect_timeout(
        &(Ipv4Addr::LOCALHOST, mixed_port).into(),
        Duration::from_secs(5),
    )?;
    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    write!(
        stream,
        "GET http://127.0.0.1:{target_port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n"
    )?;
    stream.flush()?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    Ok(resp)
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
            "port 127.0.0.1:{port} remained open after stop"
        );
        thread::sleep(Duration::from_millis(40));
    }
}

#[cfg(windows)]
fn core_engine_children(data_dir: &std::path::Path) -> Vec<(u32, String)> {
    let needle = data_dir.to_string_lossy().replace('\'', "''");
    let pid = std::process::id();
    let script = format!(
        "$core = Get-CimInstance Win32_Process -Filter \"ParentProcessId={pid}\" | Where-Object {{ $_.Name -ne 'powershell.exe' -and $_.CommandLine -like '*{needle}*' }} | Select-Object -First 1; \
         if (-not $core) {{ return }}; \
         Get-CimInstance Win32_Process -Filter \"ParentProcessId=$($core.ProcessId)\" | Where-Object {{ $_.Name -match 'sing-box|xray' }} | ForEach-Object {{ \"$($_.ProcessId) $($_.Name)\" }}"
    );
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .expect("query engine children");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut it = line.split_whitespace();
            let cpid = it.next()?.parse::<u32>().ok()?;
            let name = it.next()?.to_ascii_lowercase();
            Some((cpid, name))
        })
        .collect()
}

#[cfg(windows)]
fn core_child_count(data_dir: &std::path::Path) -> usize {
    let needle = data_dir.to_string_lossy().replace('\'', "''");
    let pid = std::process::id();
    let script = format!(
        "@(Get-CimInstance Win32_Process -Filter \"ParentProcessId={pid}\" | Where-Object {{ $_.Name -ne 'powershell.exe' -and $_.CommandLine -like '*{needle}*' }}).Count"
    );
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .expect("count core children");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse::<usize>()
        .unwrap_or(0)
}

#[test]
#[ignore = "set THRONE_TEST_CORE and THRONE_TEST_ENGINES to absolute paths"]
fn e2e_07_live_engine_connect_traffic_stats_and_disconnect() {
    let executable =
        PathBuf::from(std::env::var_os("THRONE_TEST_CORE").expect("set THRONE_TEST_CORE"));
    let Some(engines_os) = std::env::var_os("THRONE_TEST_ENGINES") else {
        eprintln!("skipping live-engine E2E: THRONE_TEST_ENGINES is not set");
        return;
    };
    let engine_dir = PathBuf::from(engines_os);
    assert!(
        engine_dir.is_absolute(),
        "THRONE_TEST_ENGINES must be an absolute path"
    );
    assert!(
        engine_dir
            .join(format!("sing-box{}", std::env::consts::EXE_SUFFIX))
            .is_file(),
        "sing-box executable missing in THRONE_TEST_ENGINES"
    );

    let socks_user = "livee2e";
    let socks_pass = "live-e2e-socks-secret-99";
    let payload = format!("LIVE-E2E-SINGBOX-OK|{}", "B".repeat(4096));
    let target = LoopbackHttpTarget::start(payload.into_bytes());
    let upstream = LoopbackSocks5Upstream::start(socks_user, socks_pass);

    let dir = tempfile::Builder::new()
        .prefix("ui-live-e2e-")
        .tempdir_in(std::env::temp_dir())
        .expect("create temp dir");
    let backend = Backend::Process {
        executable,
        data_dir: Some(dir.path().to_path_buf()),
        engine_dir: Some(engine_dir),
    };
    let mut h = Harness::open(backend);
    assert!(
        h.store.capabilities.sing_box,
        "core did not report sing_box capability"
    );

    // Subscribe to Topic::Stats so pushed Event::Stats flow straight into Store::sample.
    h.store.queue(
        Op::Subscribe {
            topics: vec![
                Topic::State,
                Topic::Catalog,
                Topic::Jobs,
                Topic::Log,
                Topic::Capture,
                Topic::Stats,
            ],
        },
        Purpose::Subscribe,
    );
    h.wait_until(Duration::from_secs(10), |s| !s.pending(Purpose::Subscribe));

    // Configure loopback-only mixed inbound with stats enabled.
    let mut settings = h.store.settings.clone();
    settings.mixed_enabled = true;
    settings.mixed_port = 0;
    settings.stats = true;
    h.call(
        Op::SetSettings {
            settings: Box::new(settings),
        },
        Purpose::SaveSettings,
    );
    h.refresh_settings();

    // Import an authenticated loopback SOCKS5 profile.
    let group_id = h.store.groups[0].id;
    let link = Secret(format!(
        "socks5://{socks_user}:{socks_pass}@127.0.0.1:{}#LiveUiE2ESocks",
        upstream.port
    ));
    let Reply::Changes(added) = h.call(
        Op::Import {
            group_id,
            data: link,
            replace: false,
        },
        Purpose::SaveProfile,
    ) else {
        panic!("expected import changes");
    };
    let profile_id = added.added[0];
    h.refresh_catalog();

    // Connect strictly through Store::connect with system_proxy=false, tun=false, system_dns=false.
    let plan = Start {
        profile_id,
        route_id: None,
        system_proxy: false,
        tun: false,
        system_dns: false,
    };
    h.store.connect(plan).expect("Store::connect");
    h.wait_until(Duration::from_secs(20), |s| {
        s.link.phase == Phase::Online && s.link.runtime.profile_id == Some(profile_id)
    });
    let mixed_port = h
        .store
        .link
        .runtime
        .mixed_port
        .expect("mixed_port assigned by sing-box");
    assert!(!h.store.link.runtime.system_proxy);
    assert!(!h.store.link.runtime.tun);
    assert!(!h.store.link.runtime.system_dns);

    #[cfg(windows)]
    {
        let engines = core_engine_children(dir.path());
        assert!(
            engines.iter().any(|(_, n)| n.contains("sing-box")),
            "expected live sing-box child process, got {engines:?}"
        );
    }

    // Drive real HTTP traffic through sing-box -> authenticated loopback SOCKS5 -> HTTP target.
    for i in 0..3 {
        let resp = http_get_via_mixed(mixed_port, target.port, &format!("/ui-e2e/{i}"))
            .expect("HTTP request through live sing-box failed");
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "unexpected HTTP status: {resp}"
        );
        assert!(resp.contains("LIVE-E2E-SINGBOX-OK"));
    }
    assert!(upstream.hits() >= 3, "upstream hits={}", upstream.hits());
    assert!(target.hits() >= 3, "target hits={}", target.hits());

    // Wait for real pushed Event::Stats to update Store::stats and Store::rates.
    let mut journal = Journal::new(128);
    let stats_deadline = Instant::now() + Duration::from_secs(12);
    loop {
        h.pump_once();
        while let Some(effect) = h.store.effects.pop_front() {
            if let Effect::Event(Event::Log {
                at,
                level,
                message,
                code,
            }) = effect
            {
                let lvl = match level {
                    throne_ui::core_client::WireLevel::Info => Level::Info,
                    throne_ui::core_client::WireLevel::Warn => Level::Warn,
                    throne_ui::core_client::WireLevel::Error => Level::Error,
                };
                journal.push(Entry {
                    time: at,
                    level: lvl,
                    message: format!("{message:?} {code:?}"),
                });
            }
        }
        if h.store.stats.totals.up > 0
            && h.store.stats.totals.down >= 3 * 4096
            && !h.store.rates.is_empty()
        {
            break;
        }
        assert!(
            Instant::now() < stats_deadline,
            "timed out waiting for live Event::Stats in Store: totals={:?}, rates={}",
            h.store.stats.totals,
            h.store.rates.len()
        );
        thread::sleep(Duration::from_millis(20));
    }
    assert!(h.store.stats.totals.up > 0);
    assert!(h.store.stats.totals.down >= 3 * 4096);
    assert!(!h.store.rates.is_empty());

    // Ensure profile credentials never leaked into Journal or Store debug state.
    let dumped = journal.export();
    assert!(
        !dumped.contains(socks_pass),
        "SOCKS password leaked into journal"
    );

    // Stop through Store::stop and confirm clean transition to Idle + port/engine teardown.
    h.store.stop().expect("Store::stop");
    h.wait_until(Duration::from_secs(10), |s| {
        s.link.phase == Phase::Idle
            && s.link.runtime.profile_id.is_none()
            && s.link.runtime.mixed_port.is_none()
    });
    wait_port_closed(mixed_port, Duration::from_secs(5));
    #[cfg(windows)]
    {
        let remaining = core_engine_children(dir.path());
        assert!(
            remaining.is_empty(),
            "engine process survived Stop: {remaining:?}"
        );
    }

    // Shutdown cleanly and verify no lingering core or engine processes.
    h.shutdown();
    #[cfg(windows)]
    {
        let deadline = Instant::now() + Duration::from_secs(5);
        while core_child_count(dir.path()) > 0 {
            assert!(Instant::now() < deadline, "core process survived Shutdown");
            thread::sleep(Duration::from_millis(50));
        }
    }
    dir.close().expect("core released database");
}

struct McpJsonRpcClient {
    child: std::process::Child,
    stdin: Option<std::process::ChildStdin>,
    stdout: std::io::BufReader<std::process::ChildStdout>,
    next_id: u64,
}

impl McpJsonRpcClient {
    fn spawn(mcp_exe: &std::path::Path, args: &[std::ffi::OsString]) -> Self {
        let mut child = std::process::Command::new(mcp_exe)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn throne-mcp");
        let stdin = Some(child.stdin.take().expect("mcp stdin"));
        let stdout = std::io::BufReader::new(child.stdout.take().expect("mcp stdout"));
        Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn send_notification(&mut self, method: &str, params: serde_json::Value) {
        let msg = serde_json::json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let stdin = self.stdin.as_mut().expect("mcp stdin open");
        serde_json::to_writer(&mut *stdin, &msg).expect("write notification");
        stdin.write_all(b"\n").expect("write newline");
        stdin.flush().expect("flush notification");
    }

    fn request(&mut self, method: &str, params: serde_json::Value) -> serde_json::Value {
        use std::io::BufRead;
        let id = self.next_id;
        self.next_id += 1;
        let msg = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let stdin = self.stdin.as_mut().expect("mcp stdin open");
        serde_json::to_writer(&mut *stdin, &msg).expect("write request");
        stdin.write_all(b"\n").expect("write newline");
        stdin.flush().expect("flush request");

        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read mcp response");
        assert!(n > 0, "unexpected EOF from throne-mcp");
        let resp: serde_json::Value =
            serde_json::from_str(&line).expect("parse mcp JSON-RPC response");
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], id);
        resp
    }

    fn call_tool(&mut self, name: &str, arguments: serde_json::Value) -> (bool, serde_json::Value) {
        let resp = self.request(
            "tools/call",
            serde_json::json!({
                "name": name,
                "arguments": arguments,
            }),
        );
        assert!(
            resp.get("error").is_none(),
            "unexpected JSON-RPC error for tool {name}: {resp}"
        );
        let result = &resp["result"];
        (
            result["isError"].as_bool().unwrap_or(false),
            result["structuredContent"].clone(),
        )
    }

    fn close(mut self) {
        self.stdin.take();
        let status = self.child.wait().expect("wait throne-mcp");
        assert!(status.success(), "throne-mcp exited with {status}");
    }
}

impl Drop for McpJsonRpcClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
#[ignore = "set THRONE_TEST_MCP and THRONE_TEST_CORE to absolute paths"]
fn e2e_08_mcp_theme_live_reload_and_diagnostics() {
    use eframe::egui::Color32;
    use throne_ui::{
        design::{
            themes::{self, BaseMode, ThemeWatcher},
            tokens::Appearance,
        },
        preferences::Preferences,
    };

    let Some(mcp_os) = std::env::var_os("THRONE_TEST_MCP") else {
        eprintln!("skipping MCP E2E: THRONE_TEST_MCP is not set");
        return;
    };
    let mcp_exe = PathBuf::from(mcp_os);
    let core_exe =
        PathBuf::from(std::env::var_os("THRONE_TEST_CORE").expect("set THRONE_TEST_CORE"));
    assert!(
        mcp_exe.is_absolute() && mcp_exe.is_file(),
        "THRONE_TEST_MCP must point to an existing absolute file: {}",
        mcp_exe.display()
    );
    assert!(
        core_exe.is_absolute() && core_exe.is_file(),
        "THRONE_TEST_CORE must point to an existing absolute file: {}",
        core_exe.display()
    );

    let ui_dir = tempfile::Builder::new()
        .prefix("ui-mcp-e2e-ui-")
        .tempdir_in(std::env::temp_dir())
        .expect("create ui temp dir");
    let data_dir = tempfile::Builder::new()
        .prefix("ui-mcp-e2e-core-")
        .tempdir_in(std::env::temp_dir())
        .expect("create core temp dir");

    // Seed baseline UI preferences and ThemeWatcher before MCP modifies files.
    let prefs_path = ui_dir.path().join("ui.json");
    let themes_dir = ui_dir.path().join("themes");
    let initial = Preferences {
        theme: Appearance::Light,
        theme_preset: "apple-light".into(),
        ..Default::default()
    };
    initial.save(&prefs_path).expect("save baseline ui.json");
    std::fs::create_dir_all(&themes_dir).expect("create themes dir");
    let mut watcher = ThemeWatcher::default();
    watcher.seed(Some(&prefs_path), Some(&themes_dir));

    let mut args = vec![
        "--mode".into(),
        "themes".into(),
        "--ui-dir".into(),
        ui_dir.path().as_os_str().to_owned(),
        "--core".into(),
        core_exe.as_os_str().to_owned(),
        "--data-dir".into(),
        data_dir.path().as_os_str().to_owned(),
    ];
    if let Some(engines) = std::env::var_os("THRONE_TEST_ENGINES") {
        args.push("--engine-dir".into());
        args.push(engines);
    }

    let mut mcp = McpJsonRpcClient::spawn(&mcp_exe, &args);
    let init = mcp.request(
        "initialize",
        serde_json::json!({
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "rust-ui-e2e", "version": "1.0.0" },
        }),
    );
    assert!(init.get("error").is_none(), "initialize error: {init}");
    assert_eq!(init["result"]["serverInfo"]["name"], "throne-mcp");
    mcp.send_notification("notifications/initialized", serde_json::json!({}));

    // Create and apply a custom OLED monochrome theme via MCP.
    let (is_err, saved) = mcp.call_tool(
        "theme_save",
        serde_json::json!({
            "id": "mcp-obsidian-custom",
            "name": "MCP Obsidian Custom",
            "mode": "dark",
            "palette": {
                "canvas": "#000000",
                "primary": "#f2f2f3",
                "on_primary": "#09090b"
            },
            "apply": true,
        }),
    );
    assert!(!is_err, "theme_save failed: {saved}");
    assert_eq!(saved["ok"], true);
    assert_eq!(saved["theme_preset"], "custom:mcp-obsidian-custom");

    // Verify ThemeWatcher detects both ui.json and themes/ changes on the next poll tick.
    thread::sleep(Duration::from_millis(1100));
    let ctx = eframe::egui::Context::default();
    let update = watcher.poll(&ctx, Some(&prefs_path), Some(&themes_dir));
    assert!(
        update.prefs_changed,
        "ThemeWatcher did not detect ui.json update"
    );
    assert!(
        update.themes_changed,
        "ThemeWatcher did not detect themes/ update"
    );

    // Verify Preferences::load, load_custom_themes, and resolve_theme_pair all agree.
    let loaded_prefs =
        Preferences::load(Some(&prefs_path)).expect("UI failed to load MCP-written ui.json");
    assert_eq!(loaded_prefs.theme_preset, "custom:mcp-obsidian-custom");
    assert_eq!(loaded_prefs.theme, Appearance::Dark);

    let custom_themes = themes::load_custom_themes(Some(&themes_dir));
    let custom = custom_themes
        .iter()
        .find(|t| t.id == "mcp-obsidian-custom")
        .expect("UI failed to load MCP-written custom theme");
    assert_eq!(custom.base, BaseMode::Dark);
    assert_eq!(custom.palette().canvas, Color32::from_rgb(0x00, 0x00, 0x00));
    assert_eq!(
        custom.palette().primary,
        Color32::from_rgb(0xf2, 0xf2, 0xf3)
    );
    assert_eq!(
        custom.palette().on_primary,
        Color32::from_rgb(0x09, 0x09, 0x0b)
    );

    let (_light, dark, forced_dark) = themes::resolve_theme_pair(&loaded_prefs, &custom_themes);
    assert_eq!(forced_dark, Some(true));
    assert_eq!(dark.canvas, Color32::from_rgb(0x00, 0x00, 0x00));
    assert_eq!(dark.primary, Color32::from_rgb(0xf2, 0xf2, 0xf3));

    // Verify live diagnostics_snapshot through throne-mcp -> throne-core without secret leaks.
    let (diag_err, diag) = mcp.call_tool("diagnostics_snapshot", serde_json::json!({}));
    assert!(!diag_err, "diagnostics_snapshot failed: {diag}");
    assert_eq!(diag["access_mode"], "themes");
    assert_eq!(diag["core"]["connected"], true);
    assert_eq!(
        diag["ui"]["active_theme_preset"],
        "custom:mcp-obsidian-custom"
    );
    assert!(
        diag["core"]["counts"]["groups"].as_u64().unwrap_or(0) >= 1,
        "expected live core groups in diagnostics: {diag}"
    );
    let diag_text = serde_json::to_string(&diag).expect("serialize diagnostics");
    let storage_key_path = data_dir.path().join("storage.key");
    if storage_key_path.is_file()
        && let Ok(raw_key) = std::fs::read(&storage_key_path)
    {
        let key_hex = raw_key
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert!(
            !key_hex.is_empty() && !diag_text.contains(&key_hex),
            "storage key leaked in diagnostics_snapshot"
        );
    }

    // Confirm --mode themes refuses core mutations cleanly.
    let (deny_err, deny_payload) = mcp.call_tool(
        "connection_control",
        serde_json::json!({ "action": "disconnect" }),
    );
    assert!(
        deny_err,
        "expected --mode themes to deny connection_control"
    );
    assert_eq!(deny_payload["error"], "permission_denied");

    mcp.close();
    ui_dir.close().expect("cleanup ui temp dir");
    data_dir.close().expect("core released database");
}
