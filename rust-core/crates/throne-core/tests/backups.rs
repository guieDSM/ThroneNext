use serde_json::json;
use throne_config::from_value;
use throne_core::{backup, restore};
use throne_model::*;
use throne_storage::Store;
use throne_sys::StateDir;

fn profile(name: &str) -> Profile {
    from_value(json!({"type":"socks","tag":name,"server":"node.example","server_port":443,"username":"user","password":"fixture"})).unwrap()
}

fn store(dir: &StateDir) -> Store {
    let s = Store::open(&dir.database(), dir.vault()).unwrap();
    s.defaults().unwrap();
    s
}

#[test]
fn selective_and_full_restore_keep_id_high_water_and_hotp_progress() {
    use BackupPart::*;
    let tmp = tempfile::tempdir().unwrap();
    let dir = StateDir::open(tmp.path()).unwrap();
    let db = store(&dir);
    let gid = db.groups().unwrap()[0].id;
    let id = db.save_profile(None, gid, profile("first")).unwrap();
    let otp = db
        .import_otp_batch("otpauth://hotp/alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0")
        .unwrap()[0];
    let old = backup(&dir, &db).unwrap();
    let later = db.save_profile(None, gid, profile("later")).unwrap();
    db.save_profile(Some(id), gid, profile("changed")).unwrap();
    db.save_settings(&throne_model::Settings {
        mixed_port: 0,
        ..Default::default()
    })
    .unwrap();
    db.record(now(), &[(Subject::Profile(id), Bytes { up: 5, down: 3 })])
        .unwrap();
    assert_eq!(db.otp_code(otp).unwrap().code.0, "755224");

    let undo = restore(&dir, &db, old.at, &[Profiles]).unwrap();
    assert_eq!(db.profiles(gid, 0, 5).unwrap()[0].upload, 5);
    assert_eq!(db.get_profile(id).unwrap().1.name, "first");
    assert!(db.get_profile(later).is_err());
    assert_eq!(db.settings().unwrap().mixed_port, 0);
    assert_eq!(dir.backups().unwrap().len(), 2);
    restore(&dir, &db, old.at, &BackupPart::ALL).unwrap();
    assert_eq!(db.settings().unwrap(), throne_model::Settings::default());
    assert_eq!(db.otp_code(otp).unwrap().code.0, "287082");
    assert_eq!(db.profiles(gid, 0, 5).unwrap()[0].upload, 0);
    let new_id = db.save_profile(None, gid, profile("new")).unwrap();
    assert!(new_id > later);

    restore(&dir, &db, undo.at, &BackupPart::ALL).unwrap();
    assert_eq!(db.get_profile(later).unwrap().1.name, "later");
    assert_eq!(db.otp_code(otp).unwrap().code.0, "359152");
    assert_eq!(db.settings().unwrap().mixed_port, 0);
    assert_eq!(db.profiles(gid, 0, 5).unwrap()[0].upload, 5);
}

#[test]
fn dangling_reference_rolls_back_and_damaged_snapshot_never_overwrites_live_data() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = StateDir::open(tmp.path()).unwrap();
    let db = store(&dir);
    let old = backup(&dir, &db).unwrap();
    let gid = db.groups().unwrap()[0].id;
    let id = db.save_profile(None, gid, profile("live")).unwrap();
    let rid = db
        .save_route(
            None,
            &Route {
                name: "saved".into(),
                default_outbound: Target::Profile(id),
                ..Route::default()
            },
        )
        .unwrap();
    assert_eq!(
        restore(&dir, &db, old.at, &[BackupPart::Profiles]),
        Err(Error::Conflict)
    );
    assert_eq!(
        db.get_route(rid).unwrap().default_outbound,
        Target::Profile(id)
    );
    assert_eq!(db.get_profile(id).unwrap().1.name, "live");
    let (path, proof) = dir.snapshot(old.at).unwrap();
    assert_eq!(
        db.restore_snapshot(&path, old.at + 1, &proof, &BackupPart::ALL, || Ok(())),
        Err(Error::SecretProtection)
    );
    let before = dir.backups().unwrap().len();
    std::fs::write(&path, b"broken").unwrap();
    assert_eq!(
        restore(&dir, &db, old.at, &BackupPart::ALL),
        Err(Error::SecretProtection)
    );
    assert_eq!(dir.backups().unwrap().len(), before);
    assert_eq!(db.get_profile(id).unwrap().1.name, "live");
    assert_eq!(restore(&dir, &db, old.at, &[]), Err(Error::InvalidInput));
}

#[test]
fn cli_creates_lists_and_restores_authenticated_copy() {
    let tmp = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_throne-core"))
            .args(args)
            .arg("--data-dir")
            .arg(tmp.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    assert!(run(&["backup"]).starts_with("core-v1/copy-"));
    let copies: Vec<BackupInfo> = serde_json::from_str(&run(&["backups"])).unwrap();
    assert_eq!(copies.len(), 1);
    let at = copies[0].at.to_string();
    assert!(run(&["restore", &at, "--only", "profiles,settings"]).starts_with("undo="));
}
