use std::{
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::Path,
    process::{Child, Command as Program, Stdio},
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant},
};
use throne_ipc::{
    self as ipc, Command as C, Event, ExportFormat, Frame, Reply, Request, Topic, model::*,
};

const EXE: &str = env!("CARGO_BIN_EXE_throne-core");
struct Ui {
    child: Child,
    incoming: Receiver<Frame>,
    id: u64,
    sequence: u64,
    events: Vec<Event>,
}

fn command(mode: &str, base: &Path) -> Program {
    let mut p = Program::new(EXE);
    p.arg(mode).arg("--data-dir").arg(base);
    p
}
fn wait(child: &mut Child) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.success();
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("exit timeout");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
impl Ui {
    fn launch(base: &Path, engine: bool) -> Self {
        let mut p = command("serve", base);
        if engine {
            p.arg("--engine-dir")
                .arg(std::env::var_os("THRONE_TEST_ENGINES").unwrap());
        }
        let mut child = p
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = child.stdout.take().unwrap();
        let (tx, incoming) = mpsc::channel();
        std::thread::spawn(move || {
            while let Some(frame) = ipc::read(&mut out).unwrap() {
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
    fn next(&mut self) -> Option<Result<Reply>> {
        let frame = self
            .incoming
            .recv_timeout(Duration::from_secs(20))
            .expect("missing response from daemon");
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
            self.child.stdin.as_mut().unwrap(),
            &Request::new(self.id, cmd),
        )
        .unwrap();
        loop {
            if let Some(response) = self.next() {
                return response;
            }
        }
    }
    fn ok(&mut self, cmd: C) -> Reply {
        self.call(cmd).unwrap()
    }
    fn job(&mut self, cmd: C) -> Result<()> {
        let Reply::Job(id) = self.call(cmd)? else {
            panic!("job expected")
        };
        loop {
            assert!(self.next().is_none());
            if let Some(Event::Finished { job_id, error, .. }) = self.events.last()
                && *job_id == id
            {
                return error.map_or(Ok(()), Err);
            }
        }
    }
    fn hello(&mut self) {
        assert!(matches!(
            self.ok(C::Hello {}),
            Reply::Hello { version: 1, .. }
        ));
        self.ok(C::Subscribe {
            topics: vec![
                Topic::Log,
                Topic::State,
                Topic::Catalog,
                Topic::Jobs,
                Topic::Stats,
            ],
        });
    }
    fn eof(&mut self) {
        drop(self.child.stdin.take());
        assert!(wait(&mut self.child));
    }
    fn exit(&mut self) {
        assert!(matches!(self.ok(C::Shutdown {}), Reply::Ok));
        assert!(wait(&mut self.child));
    }
}
impl Drop for Ui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
#[ignore = "requires THRONE_TEST_ENGINES with sing-box"]
fn install_check_tamper_and_remove_rule_set() {
    use sha2::{Digest, Sha256};
    let tmp = tempfile::tempdir().unwrap();
    let raw = tmp.path().join("input.json");
    let compiled = tmp.path().join("compiled.srs");
    std::fs::write(
        &raw,
        br#"{"version":2,"rules":[{"domain_suffix":["example.org"]}]}"#,
    )
    .unwrap();
    let path = std::path::PathBuf::from(std::env::var_os("THRONE_TEST_ENGINES").unwrap())
        .join(format!("sing-box{}", std::env::consts::EXE_SUFFIX));
    assert!(path.is_absolute());
    assert!(
        Program::new(path)
            .args(["rule-set", "compile", "-o"])
            .arg(&compiled)
            .arg(raw)
            .status()
            .unwrap()
            .success()
    );
    let bytes = std::fs::read(compiled).unwrap();
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let file = RuleSet::managed_file(&digest).unwrap();
    let mut ui = Ui::launch(tmp.path(), true);
    ui.hello();
    let install = |sha256| C::InstallRuleSet {
        source: RuleSetSource::Base64(Secret(standard64(&bytes))),
        sha256,
    };
    assert!(matches!(
        ui.call(install("../x".into())),
        Err(Error::InvalidInput)
    ));
    assert_eq!(ui.job(install("0".repeat(64))), Err(Error::InvalidConfig));
    ui.job(install(digest.clone())).unwrap();
    assert_eq!(ui.job(install(digest.clone())), Err(Error::Conflict));
    let Reply::RuleSets(sets) = ui.ok(C::RuleSets {}) else {
        panic!()
    };
    assert!(
        sets.iter()
            .any(|s| s.managed && s.file == file && s.bytes == bytes.len() as u64)
    );
    let route = Route {
        name: "fixture".into(),
        rule_set: vec![RuleSet {
            tag: "block".into(),
            file: file.clone(),
            origin: None,
        }],
        rules: vec![Rule {
            rule_set: vec!["block".into()],
            action: Action::Reject,
            ..Rule::default()
        }],
        ..Route::default()
    };
    let Reply::Id(rid) = ui.ok(C::SaveRoute {
        id: None,
        route: Box::new(route),
    }) else {
        panic!()
    };
    let Reply::Groups(groups) = ui.ok(C::Groups {}) else {
        panic!()
    };
    let profile = throne_config::from_value(serde_json::json!({"type":"direct"})).unwrap();
    let Reply::Id(id) = ui.ok(C::SaveProfile {
        group_id: groups[0].id,
        id: None,
        profile,
    }) else {
        panic!()
    };
    ui.ok(C::SetSettings {
        settings: Box::new(Settings {
            mixed_port: 0,
            ..Settings::default()
        }),
    });
    let validate = || C::Validate {
        start: Start {
            profile_id: id,
            route_id: Some(rid),
            ..Start::default()
        },
    };
    assert!(matches!(ui.ok(validate()), Reply::Ok));
    let remove = || C::RemoveRuleSet {
        sha256: digest.clone(),
    };
    assert!(matches!(ui.call(remove()), Err(Error::Conflict)));
    let deployed = tmp.path().join("core-v1").join("rules").join(&file);
    std::fs::write(&deployed, b"bad").unwrap();
    assert!(matches!(ui.call(validate()), Err(Error::InvalidConfig)));
    ui.ok(C::DeleteRoute { id: rid });
    ui.ok(remove());
    assert!(!deployed.exists());
    ui.exit();
}

#[test]
fn catalogue_routes_otp_and_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let mut ui = Ui::launch(temp.path(), false);
    assert!(matches!(
        ui.call(C::Status {}),
        Err(Error::HandshakeRequired)
    ));
    ui.hello();
    assert!(matches!(ui.ok(C::Migration {}), Reply::Migration(None)));
    ui.ok(C::SetSettings {
        settings: Box::new(Settings {
            mixed_port: 0,
            ..Settings::default()
        }),
    });
    let Reply::Groups(groups) = ui.ok(C::Groups {}) else {
        panic!()
    };
    let gid = groups[0].id;
    let data = Secret("socks://user:example-private@node.example:1080#MyServer".into());
    let Reply::Preview(preview) = ui.ok(C::PreviewImport { data: data.clone() }) else {
        panic!()
    };
    assert_eq!(preview[0].name, "MyServer");
    let Reply::Changes(changes) = ui.ok(C::Import {
        group_id: gid,
        data,
        replace: false,
    }) else {
        panic!()
    };
    let id = changes.added[0];
    let Reply::Profiles(rows) = ui.ok(C::Profiles {
        group_id: gid,
        offset: 0,
        limit: 10,
    }) else {
        panic!()
    };
    assert!(
        !serde_json::to_string(&rows)
            .unwrap()
            .contains("example-private")
    );
    assert_eq!(rows[0].id, id);
    let Reply::Export(links) = ui.ok(C::Export {
        ids: vec![id],
        format: ExportFormat::Base64,
    }) else {
        panic!()
    };
    assert!(matches!(
        ui.ok(C::PreviewImport { data: links }),
        Reply::Preview(_)
    ));
    ui.ok(C::CopyProfiles {
        ids: vec![id],
        group_id: gid,
    });
    let Reply::Changes(changes) = ui.ok(C::Deduplicate { group_id: gid }) else {
        panic!()
    };
    assert_eq!(changes.removed.len(), 1);
    let Reply::Routes(items) = ui.ok(C::Routes {}) else {
        panic!()
    };
    let route_id = items[0].id;
    ui.ok(C::Exceptions {
        route_ids: vec![route_id],
        entries: vec!["example.org".into()],
        remove: false,
    });
    let Reply::Decision(d) = ui.ok(C::Explain {
        route_id,
        probe: Box::new(Probe {
            domain: Some("docs.example.org".into()),
            ..Probe::default()
        }),
    }) else {
        panic!()
    };
    assert_eq!(d.target, Some(Target::DIRECT));
    let Reply::Export(data) = ui.ok(C::ExportRoute {
        id: route_id,
        link: true,
    }) else {
        panic!()
    };
    assert!(matches!(ui.ok(C::PreviewRoute { data }), Reply::Route(_)));
    let Reply::Id(otp) = ui.ok(C::OtpImport {
        data: Secret(
            "otpauth://hotp/Alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0".into(),
        ),
    }) else {
        panic!()
    };
    let Reply::Code(value) = ui.ok(C::OtpCode { id: otp }) else {
        panic!()
    };
    assert_eq!(value.code.0, "755224");
    assert!(
        !serde_json::to_string(&ui.events)
            .unwrap()
            .contains("example-private")
    );
    assert!(ui.events.iter().any(|e| matches!(e, Event::Catalog)));
    assert!(matches!(
        ui.call(C::Validate {
            start: Start {
                profile_id: id,
                ..Start::default()
            }
        }),
        Err(Error::EngineMissing)
    ));
    ui.eof();
    let mut ui = Ui::launch(temp.path(), false);
    ui.hello();
    let Reply::Code(value) = ui.ok(C::OtpCode { id: otp }) else {
        panic!()
    };
    assert_eq!(value.code.0, "287082");
    let Reply::Profile(p) = ui.ok(C::GetProfile { id }) else {
        panic!()
    };
    assert_eq!(p.settings["password"], "example-private");
    let Reply::Keys(key) = ui.ok(C::WireguardKeys {}) else {
        panic!()
    };
    assert_eq!(decode64(&key.public).unwrap().len(), 32);
    assert_eq!(decode64(&key.private.0).unwrap()[0] & 7, 0);
    ui.exit();
    let backup = command("backup", temp.path()).output().unwrap();
    assert!(backup.status.success());
    let path = String::from_utf8(backup.stdout).unwrap();
    assert!(temp.path().join(path.trim()).is_file());
}

#[test]
fn malformed_input_is_fatal_and_redacted() {
    let dir = tempfile::tempdir().unwrap();
    let mut p = command("serve", dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let raw = br#"{"version":1,"id":1,"command":{"op":"hello","private":"DO_NOT_PRINT_THIS"}}"#;
    let mut stdin = p.stdin.take().unwrap();
    stdin.write_all(&(raw.len() as u32).to_le_bytes()).unwrap();
    stdin.write_all(raw).unwrap();
    drop(stdin);
    assert!(!wait(&mut p));
    let result = p.wait_with_output().unwrap();
    assert!(result.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&result.stderr).contains("DO_NOT_PRINT_THIS"));
}

#[test]
fn watcher_ack_and_parent_loss() {
    for disarm in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut child = command("watch", dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = [0];
        child.stdout.take().unwrap().read_exact(&mut ready).unwrap();
        assert_eq!(&ready, b"R");
        if disarm {
            child.stdin.as_mut().unwrap().write_all(b"X").unwrap();
        }
        drop(child.stdin.take());
        assert!(wait(&mut child));
        assert_eq!(dir.path().join("core-v1/storage.key").exists(), !disarm);
    }
}

#[test]
fn test_results_are_streamed_and_saved() {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut ui = Ui::launch(dir.path(), false);
    ui.hello();
    let data = Secret(format!(
        "socks://127.0.0.1:{}#Local",
        listener.local_addr().unwrap().port()
    ));
    let Reply::Changes(changes) = ui.ok(C::Import {
        group_id: 1,
        data,
        replace: false,
    }) else {
        panic!()
    };
    let id = changes.added[0];
    let Reply::Job(job) = ui.ok(C::Test {
        ids: vec![id],
        kind: TestKind::Tcp,
        url: None,
    }) else {
        panic!()
    };
    while !ui
        .events
        .iter()
        .any(|e| matches!(e,Event::Finished{job_id,error:None,..} if *job_id==job))
    {
        assert!(ui.next().is_none());
    }
    assert!(
        ui.events
            .iter()
            .any(|e| matches!(e,Event::Test{result,..} if result.latency_ms.is_some()))
    );
    let Reply::Profiles(items) = ui.ok(C::Profiles {
        group_id: 1,
        limit: 1,
        offset: 0,
    }) else {
        panic!()
    };
    assert!(items[0].latency_ms.is_some_and(|n| n > 0));
    ui.exit();
}

#[test]
#[ignore = "requires THRONE_TEST_ENGINES"]
fn eof_and_force_kill_stop_the_engine() {
    for hard in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut ui = Ui::launch(dir.path(), true);
        ui.hello();
        let settings = Settings {
            mixed_port: 0,
            ..Settings::default()
        };
        ui.ok(C::SetSettings {
            settings: Box::new(settings),
        });
        let data = Secret(r#"{"type":"direct","tag":"Direct"}"#.into());
        let Reply::Changes(ids) = ui.ok(C::Import {
            group_id: 1,
            data,
            replace: false,
        }) else {
            panic!()
        };
        let start = Start {
            profile_id: ids.added[0],
            ..Start::default()
        };
        ui.ok(C::Validate {
            start: start.clone(),
        });
        let Reply::Status(runtime) = ui.ok(C::Start { start }) else {
            panic!()
        };
        let port = runtime.mixed_port.unwrap();
        assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok());
        assert!(matches!(
            ui.call(C::DeleteProfiles { ids: ids.added }),
            Err(Error::Busy)
        ));
        if hard {
            ui.child.kill().unwrap();
            wait(&mut ui.child);
        } else {
            ui.eof();
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while TcpStream::connect_timeout(
            &(Ipv4Addr::LOCALHOST, port).into(),
            Duration::from_millis(100),
        )
        .is_ok()
        {
            assert!(Instant::now() < deadline, "engine survived daemon exit");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[test]
fn long_data_dir_cli_and_ipc_roundtrip() {
    let temp = tempfile::tempdir().unwrap();
    let mut base = temp.path().to_path_buf();
    let mut depth = 0usize;
    while base.to_str().unwrap().len() < 260 {
        base.push(format!("data-dir-{depth:02}-{}", "d".repeat(28)));
        depth += 1;
    }
    assert!(base.to_str().unwrap().len() >= 260);

    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Ok(native) = host_path(&self.0) {
                let _ = std::fs::remove_dir_all(native);
            }
        }
    }
    let _cleanup = Cleanup(base.clone());

    let out = command("backups", &base).output().unwrap();
    assert!(
        out.status.success(),
        "backups failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "[]");

    let mut ui = Ui::launch(&base, false);
    ui.hello();
    let data = Secret("vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?security=tls&sni=long.example#LongPath".into());
    let Reply::Changes(added) = ui.ok(C::Import {
        group_id: 1,
        data,
        replace: false,
    }) else {
        panic!("expected changes")
    };
    assert_eq!(added.added.len(), 1);
    let Reply::Backup(snap) = ui.ok(C::Backup {}) else {
        panic!("expected backup")
    };
    let Reply::Backups(list) = ui.ok(C::Backups {}) else {
        panic!("expected backups")
    };
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].at, snap.at);
    ui.exit();

    let out = command("backups", &base).output().unwrap();
    assert!(out.status.success());
    let listed: Vec<BackupInfo> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].at, snap.at);

    let out = command("backup", &base).output().unwrap();
    assert!(
        out.status.success(),
        "backup failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Program::new(EXE)
        .args(["restore", &snap.at.to_string()])
        .arg("--data-dir")
        .arg(&base)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "restore failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn delete_group_ipc_contract_enforces_not_found_and_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let mut ui = Ui::launch(dir.path(), false);
    ui.hello();
    let Reply::Groups(groups) = ui.ok(C::Groups {}) else {
        panic!()
    };
    let default_id = groups[0].id;

    // Nonexistent group returns NotFound even when only one group exists.
    assert!(matches!(
        ui.call(C::DeleteGroup { id: 999_999 }),
        Err(Error::NotFound)
    ));
    // Sole remaining group cannot be deleted.
    assert!(matches!(
        ui.call(C::DeleteGroup { id: default_id }),
        Err(Error::Conflict)
    ));

    let Reply::Id(second_id) = ui.ok(C::SaveGroup {
        id: None,
        group: Group {
            name: "Second".into(),
            ..Group::default()
        },
    }) else {
        panic!()
    };
    let Reply::Changes(added) = ui.ok(C::Import {
        group_id: second_id,
        data: Secret("socks://127.0.0.1:1080#One".into()),
        replace: false,
    }) else {
        panic!()
    };

    // Non-empty group returns Conflict and keeps its profile intact.
    assert!(matches!(
        ui.call(C::DeleteGroup { id: second_id }),
        Err(Error::Conflict)
    ));
    let Reply::Profiles(still) = ui.ok(C::Profiles {
        group_id: second_id,
        offset: 0,
        limit: 10,
    }) else {
        panic!()
    };
    assert_eq!(still.len(), 1);

    // Deleting profiles makes the group removable.
    ui.ok(C::DeleteProfiles { ids: added.added });
    assert!(matches!(ui.ok(C::DeleteGroup { id: second_id }), Reply::Ok));
    ui.exit();
}
