//! End-to-end flows driving `rust-ui`'s real `Store` and `Backend::Process`
//! against a live `throne-core` executable without external internet access.
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};
use throne_ui::{
    core_client::{Backend, Client, Command as Op, Event, Reply, dto::*},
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

    // UI guards non-empty group deletion via group.count > 0; core also returns Missing for unknown IDs.
    assert_eq!(h.store.group(group_a).unwrap().count, 5);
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
