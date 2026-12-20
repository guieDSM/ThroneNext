//! The test never touches the default database, installs engines, refreshes a
//! subscription, starts a proxy, or changes network configuration. The caller
//! must supply a trusted local peer explicitly.
use std::{path::PathBuf, time::Duration};
use throne_ui::{
    core_client::{
        Backend, Client, Command as Op, CoreClient, Event, ExportFormat, Frame, Reply, Request,
        Topic, VERSION, dto::*,
    },
    forms::ProfileForm,
    routes::Target as Match,
    validation::Issue,
};

struct Session {
    client: Client,
    id: u64,
    catalog_events: usize,
}

impl Session {
    async fn open(backend: &Backend) -> Self {
        let mut peer = Self {
            client: backend.open(|| {}).unwrap(),
            id: 0,
            catalog_events: 0,
        };
        assert!(matches!(
            peer.rpc(Op::Hello {}).await,
            Reply::Hello {
                version: VERSION,
                ..
            }
        ));
        assert!(matches!(
            peer.rpc(Op::Subscribe {
                topics: vec![
                    Topic::Catalog,
                    Topic::State,
                    Topic::Jobs,
                    Topic::Log,
                    Topic::Capture
                ]
            })
            .await,
            Reply::Ok
        ));
        assert!(matches!(
            peer.rpc(Op::Status {}).await,
            Reply::Status(Runtime {
                profile_id: None,
                ..
            })
        ));
        peer
    }
    async fn rpc(&mut self, op: Op) -> Reply {
        self.id += 1;
        self.client
            .submit(Request::new(self.id, op))
            .expect("send request");
        loop {
            match self.client.receive().await.expect("IPC reply") {
                Frame::Event {
                    event: Event::Catalog,
                    ..
                } => self.catalog_events += 1,
                Frame::Event { .. } => {}
                Frame::Response { id, result } => {
                    assert_eq!(id, self.id);
                    return result;
                }
                Frame::Error { id, code } => panic!("request {id} failed with {code:?}"),
            }
        }
    }
    async fn shutdown(mut self) {
        assert!(matches!(self.rpc(Op::Shutdown {}).await, Reply::Ok));
        assert!(matches!(self.client.receive().await, Err(Issue::Offline)));
    }
}

async fn check_catalog(peer: &mut Session, group_id: Id, profile_id: Id) {
    let input = encode64(b"https://sub.example.org/list");
    let Reply::Sources(sources) = peer
        .rpc(Op::PreviewSource {
            data: Secret(format!("throne://addsub/{input}")),
        })
        .await
    else {
        panic!("subscription preview")
    };
    assert_eq!(sources.len(), 1);
    assert!(!sources[0].route);
    let Reply::Changes(copies) = peer
        .rpc(Op::CopyProfiles {
            ids: vec![profile_id],
            group_id,
        })
        .await
    else {
        panic!("copy")
    };
    assert_eq!(copies.added.len(), 1);
    let Reply::Changes(dedup) = peer.rpc(Op::Deduplicate { group_id }).await else {
        panic!("deduplicate")
    };
    assert!(dedup.removed.contains(&copies.added[0]));
    assert!(!dedup.removed.contains(&profile_id));
    let Reply::Changes(unavailable) = peer.rpc(Op::RemoveUnavailable { group_id }).await else {
        panic!("remove unavailable")
    };
    assert!(unavailable.removed.is_empty());
    let mut form = ProfileForm::new(group_id, Protocol::Autoselector);
    form.name = "For travel".into();
    let Reply::Id(id) = peer
        .rpc(Op::SaveProfile {
            id: None,
            group_id,
            profile: form.build().unwrap(),
        })
        .await
    else {
        panic!("selector")
    };
    let Reply::SelectorPlan(plan) = peer.rpc(Op::SelectorPlan { profile_id: id }).await else {
        panic!("selector plan")
    };
    assert!(plan.built.contains(&profile_id));
    assert!(!plan.built.contains(&id));
    assert!(matches!(
        peer.rpc(Op::SelectorHistory { profile_id: id }).await,
        Reply::SelectorHistory(_)
    ));
    for scope in [TrafficScope::Apps, TrafficScope::Profiles] {
        let until = now();
        let Reply::Traffic(page) = peer
            .rpc(Op::Traffic {
                scope,
                from: until - 86_400,
                until,
                offset: 0,
                limit: 128,
            })
            .await
        else {
            panic!("traffic")
        };
        assert!(page.rows.is_empty() && !page.has_more);
    }
}

async fn check_private_storage(peer: &mut Session) {
    assert!(
        matches!(peer.rpc(Op::LegacyItems{offset:0,limit:64}).await,Reply::LegacyItems(items) if items.is_empty())
    );
    assert!(matches!(
        peer.rpc(Op::RuleSets {}).await,
        Reply::RuleSets(_)
    ));
    let Reply::Id(id) = peer
        .rpc(Op::OtpSave {
            id: None,
            entry: Otp {
                name: "Test".into(),
                issuer: "example.org".into(),
                secret: Secret("JBSWY3DPEHPK3PXP".into()),
                ..Default::default()
            },
        })
        .await
    else {
        panic!("OTP")
    };
    let Reply::Code(code) = peer.rpc(Op::OtpCode { id }).await else {
        panic!("code")
    };
    assert_eq!(code.code.0.len(), 6);
    let Reply::Export(data) = peer
        .rpc(Op::OtpExportBatch {
            ids: vec![id],
            format: OtpFormat::Json,
        })
        .await
    else {
        panic!("OTP export")
    };
    assert!(matches!(peer.rpc(Op::OtpDelete { id }).await, Reply::Ok));
    let Reply::Ids(ids) = peer.rpc(Op::OtpImportBatch { data }).await else {
        panic!("OTP import")
    };
    assert_eq!(ids.len(), 1);
    let Reply::Backup(snapshot) = peer.rpc(Op::Backup {}).await else {
        panic!("backup")
    };
    assert!(snapshot.bytes > 0);
    assert!(matches!(
        peer.rpc(Op::OtpDelete { id: ids[0] }).await,
        Reply::Ok
    ));
    let Reply::Backup(undo) = peer
        .rpc(Op::Restore {
            at: snapshot.at,
            parts: vec![BackupPart::Otp],
        })
        .await
    else {
        panic!("selective restore")
    };
    assert_ne!(undo.at, snapshot.at);
    let Reply::OtpList(items) = peer.rpc(Op::OtpList {}).await else {
        panic!("list")
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name, "Test");
    let Reply::Backups(items) = peer.rpc(Op::Backups {}).await else {
        panic!("backups")
    };
    assert!(items.contains(&undo) && items.contains(&snapshot));
}

async fn exercise(backend: Backend) {
    let mut peer = Session::open(&backend).await;
    assert!(matches!(
        peer.rpc(Op::Migration {}).await,
        Reply::Migration(_)
    ));
    let Reply::Groups(groups) = peer.rpc(Op::Groups {}).await else {
        panic!("groups");
    };
    assert!(!groups.is_empty());
    let Reply::Settings(mut settings) = peer.rpc(Op::Settings {}).await else {
        panic!("settings");
    };
    settings.retention_days = 60;
    settings.tls = TlsDefaults {
        fingerprint: Some("chrome".into()),
        ..Default::default()
    };
    settings.route_refresh_minutes = 120;
    settings.mixed_auth = Some(MixedAuth {
        username: Secret("test-user".into()),
        password: Secret("fixture-only".into()),
    });
    settings.dns.strategy = DnsStrategy::Auto;
    settings.dns.answers.push(DnsAnswer {
        selectors: vec![
            "domain:cdn.example.org".into(),
            "domain_suffix:example.net".into(),
        ],
        ipv4: Some("192.0.2.4".parse().unwrap()),
        ipv6: None,
    });
    settings.ntp = Some(Ntp {
        server: "clock.example.net".into(),
        port: 123,
        interval_secs: 600,
        via_proxy: false,
    });
    throne_ui::validation::settings(&settings).unwrap();
    assert!(matches!(
        peer.rpc(Op::SetSettings { settings }).await,
        Reply::Ok
    ));
    let Reply::Id(group_id) = peer
        .rpc(Op::SaveGroup {
            id: None,
            group: Group {
                name: "UI test".into(),
                ..Default::default()
            },
        })
        .await
    else {
        panic!("save group");
    };
    let mut form = ProfileForm::new(group_id, Protocol::Socks);
    form.name = "Helsinki".into();
    form.server = "fi.example.org".into();
    let Reply::Id(profile_id) = peer
        .rpc(Op::SaveProfile {
            id: None,
            group_id,
            profile: form.build().unwrap(),
        })
        .await
    else {
        panic!("profile");
    };
    let Reply::Export(links) = peer
        .rpc(Op::Export {
            ids: vec![profile_id],
            format: ExportFormat::Links,
        })
        .await
    else {
        panic!("export");
    };
    let Reply::Preview(rows) = peer
        .rpc(Op::PreviewImport {
            data: links.clone(),
        })
        .await
    else {
        panic!("preview");
    };
    assert_eq!(rows.len(), 1);
    let Reply::Changes(changes) = peer
        .rpc(Op::Import {
            group_id,
            data: links,
            replace: false,
        })
        .await
    else {
        panic!("import");
    };
    assert!(changes.added.len() + changes.unchanged as usize > 0);
    check_catalog(&mut peer, group_id, profile_id).await;
    check_private_storage(&mut peer).await;
    let Reply::Id(route_id) = peer
        .rpc(Op::SaveRoute {
            id: None,
            route: Box::new(Route {
                name: "Office".into(),
                ..Default::default()
            }),
        })
        .await
    else {
        panic!("save route");
    };
    let target = Match::site("https://news.example.org/item?x=y").unwrap();
    let entries = vec![target.line(), Match::site("192.168.0.0/16").unwrap().line()];
    assert!(matches!(
        peer.rpc(Op::Exceptions {
            route_ids: vec![route_id],
            entries: entries.clone(),
            remove: false
        })
        .await,
        Reply::Ok
    ));
    let Reply::Decision(decision) = peer
        .rpc(Op::Explain {
            route_id,
            probe: Box::new(target.probe()),
        })
        .await
    else {
        panic!("decision");
    };
    assert_eq!(decision.target, Some(Target::DIRECT));
    let Reply::Route(route) = peer.rpc(Op::GetRoute { id: route_id }).await else {
        panic!("route");
    };
    assert_eq!(route.rules.len(), 2);
    assert!(route.rules.iter().all(|r| Match::managed(r).is_some()));
    for link in [true, false] {
        let Reply::Export(data) = peer.rpc(Op::ExportRoute { id: route_id, link }).await else {
            panic!("route export");
        };
        let Reply::Route(preview) = peer.rpc(Op::PreviewRoute { data: data.clone() }).await else {
            panic!("route preview");
        };
        assert_eq!(preview.rules.len(), 2);
        assert!(matches!(
            peer.rpc(Op::ImportRoute { data }).await,
            Reply::Id(_)
        ));
    }
    assert!(matches!(
        peer.rpc(Op::Exceptions {
            route_ids: vec![route_id],
            entries,
            remove: true
        })
        .await,
        Reply::Ok
    ));
    assert!(peer.catalog_events >= 4);
    peer.shutdown().await;
    let mut restored = Session::open(&backend).await;
    let Reply::Profiles(items) = restored
        .rpc(Op::Profiles {
            group_id,
            offset: 0,
            limit: 128,
        })
        .await
    else {
        panic!("catalog after re-open");
    };
    assert_eq!(items[0].id, profile_id);
    let Reply::Route(route) = restored.rpc(Op::GetRoute { id: route_id }).await else {
        panic!("route after re-open");
    };
    assert!(route.rules.is_empty());
    let Reply::Settings(settings) = restored.rpc(Op::Settings {}).await else {
        panic!("settings after re-open");
    };
    assert_eq!(settings.retention_days, 60);
    assert_eq!(settings.route_refresh_minutes, 120);
    assert_eq!(settings.dns.answers.len(), 1);
    assert_eq!(settings.ntp.unwrap().interval_secs, 600);
    assert!(settings.mixed_auth.is_some());
    assert_eq!(settings.tls.fingerprint.as_deref(), Some("chrome"));
    restored.shutdown().await;
}

#[test]
#[ignore = "set THRONE_TEST_CORE to the absolute path of a trusted throne-core executable"]
fn private_stdio_round_trip() {
    let executable =
        PathBuf::from(std::env::var_os("THRONE_TEST_CORE").expect("set THRONE_TEST_CORE"));
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target");
    std::fs::create_dir_all(&root).unwrap();
    let dir = tempfile::tempdir_in(root).unwrap();
    let backend = Backend::Process {
        executable,
        data_dir: Some(dir.path().to_path_buf()),
        engine_dir: Some(dir.path().join("empty-engines")),
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(40), exercise(backend))
                .await
                .expect("live peer timed out")
        });
    dir.close().expect("peer released its database");
}
