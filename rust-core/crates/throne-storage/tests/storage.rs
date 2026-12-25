use rusqlite::Connection;
use serde_json::json;
use std::collections::HashSet;
use throne_config::from_value;
use throne_model::*;
use throne_storage::{Store, Vault};
use zeroize::Zeroizing;

fn node(host: &str, password: &str) -> Profile {
    from_value(
        json!({"type":"socks","tag":host,"server":host,"server_port":1080,"password":password}),
    )
    .unwrap()
}
fn group(name: &str) -> Group {
    Group {
        name: name.into(),
        ..Group::default()
    }
}

#[test]
fn url_cleanup_is_scoped_to_opted_in_successful_batches_and_free_nodes() {
    let db = Store::memory().unwrap();
    let gid = db
        .save_group(
            None,
            &Group {
                auto_clear_unavailable: true,
                ..group("URLs")
            },
        )
        .unwrap();
    let other = db.save_group(None, &group("Keep")).unwrap();
    let mut ids = Vec::new();
    for i in 0..8 {
        let id = db
            .save_profile(
                None,
                if i < 6 { gid } else { other },
                node(&format!("s{i}.example"), "test"),
            )
            .unwrap();
        ids.push(id);
        let success = i == 0 || i == 6;
        db.save_test(
            TestKind::Url,
            &TestResult {
                profile_id: id,
                error: (!success).then_some(Error::Network),
                latency_ms: success.then_some(45),
                ..Default::default()
            },
        )
        .unwrap();
    }
    db.save_profile(
        None,
        gid,
        from_value(json!({"type":"chain","list":[ids[2],ids[0]]})).unwrap(),
    )
    .unwrap();
    db.save_profile(
        None,
        gid,
        from_value(json!({"type":"autoselector","gid":gid,"pinned_id":ids[4]})).unwrap(),
    )
    .unwrap();
    db.save_test(
        TestKind::Url,
        &TestResult {
            profile_id: ids[0],
            error: Some(Error::EngineMissing),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(db.profiles(gid, 0, 1).unwrap()[0].latency_ms, Some(45));
    let active = HashSet::from([ids[1]]);
    assert!(
        db.prune_tested(&[(ids[3], false)], &active)
            .unwrap()
            .removed
            .is_empty()
    );
    let results = [
        (ids[0], true),
        (ids[1], false),
        (ids[2], false),
        (ids[3], false),
        (ids[4], false),
        (ids[6], true),
        (ids[7], false),
    ];
    assert_eq!(
        db.prune_tested(&results, &active).unwrap().removed,
        [ids[3]]
    );
    assert!(db.get_profile(ids[5]).is_ok());
    assert!(db.get_profile(ids[7]).is_ok());
}

#[test]
fn transaction_preserves_reference_integrity_and_order() {
    let store = Store::memory().unwrap();
    store.defaults().unwrap();
    store.defaults().unwrap();
    let gid = store.groups().unwrap()[0].id;
    let other = store.save_group(None, &group("Another")).unwrap();
    let a = store
        .save_profile(None, gid, node("a.example", "p"))
        .unwrap();
    let b = store
        .save_profile(None, gid, node("b.example", "p"))
        .unwrap();
    let c = store
        .save_profile(
            None,
            other,
            from_value(json!({"type":"chain","list":[a,b]})).unwrap(),
        )
        .unwrap();
    assert_eq!(store.delete_group(gid), Err(Error::Conflict));
    assert_eq!(store.delete_profiles(&[b]), Err(Error::Conflict));
    store.order_profiles(&[b, a], gid).unwrap();
    assert_eq!(store.order_profiles(&[b, b], gid), Err(Error::InvalidInput));
    assert_eq!(store.profiles(gid, 0, 1).unwrap()[0].id, b);
    assert_eq!(store.delete_profiles(&[c, 999]), Err(Error::NotFound));
    assert!(store.get_profile(c).is_ok());
    let rid = store
        .save_route(
            None,
            &Route {
                name: "route".into(),
                default_outbound: Target::Profile(b),
                ..Route::default()
            },
        )
        .unwrap();
    assert_eq!(store.delete_profiles(&[c, a, b]), Err(Error::Conflict));
    assert_eq!(store.profiles(gid, 0, 10).unwrap().len(), 2);
    store.delete_route(rid).unwrap();
    store.delete_profiles(&[b, c]).unwrap();
    store.move_profiles(&[a], other).unwrap();
    store.delete_group(gid).unwrap();
    assert_eq!(store.get_profile(a).unwrap().0, other);
}

#[test]
fn delete_group_enforces_empty_non_last_and_existence_contract() {
    let store = Store::memory().unwrap();
    store.defaults().unwrap();
    let default_gid = store.groups().unwrap()[0].id;

    // Nonexistent group returns NotFound even when only one group exists.
    assert_eq!(store.delete_group(999_999), Err(Error::NotFound));
    assert_eq!(store.delete_group(-1), Err(Error::NotFound));

    // Cannot delete the sole remaining empty group.
    assert_eq!(store.delete_group(default_gid), Err(Error::Conflict));
    assert_eq!(store.groups().unwrap().len(), 1);

    // Add a second group with an unreferenced profile; deleting non-empty group must return Conflict
    // and preserve both the group and its profile (no silent ON DELETE CASCADE).
    let second_gid = store.save_group(None, &group("Second")).unwrap();
    let p_id = store
        .save_profile(None, second_gid, node("solo.example", "pw"))
        .unwrap();
    assert_eq!(store.delete_group(second_gid), Err(Error::Conflict));
    assert!(store.get_group(second_gid).is_ok());
    assert!(store.get_profile(p_id).is_ok());

    // An empty group referenced by an AutoSelector in another group also returns Conflict.
    let target_gid = store.save_group(None, &group("SelectorTarget")).unwrap();
    let sel_id = store
        .save_profile(
            None,
            default_gid,
            from_value(json!({"type":"autoselector","gid":target_gid})).unwrap(),
        )
        .unwrap();
    assert_eq!(store.delete_group(target_gid), Err(Error::Conflict));
    assert!(store.get_group(target_gid).is_ok());

    // Once the AutoSelector reference is removed, deleting the empty non-last group succeeds.
    store.delete_profiles(&[sel_id]).unwrap();
    store.delete_group(target_gid).unwrap();
    assert_eq!(store.get_group(target_gid), Err(Error::NotFound));

    // Emptying second_gid allows deleting it, leaving default_gid as the last group.
    store.delete_profiles(&[p_id]).unwrap();
    store.delete_group(second_gid).unwrap();
    assert_eq!(store.groups().unwrap().len(), 1);
    assert_eq!(store.delete_group(default_gid), Err(Error::Conflict));
}

#[test]
fn subscription_rotation_protection_and_rollup() {
    let db = Store::memory().unwrap();
    let g = Group {
        subscription: Some(Secret("https://a.example/sub".into())),
        ..group("Sub")
    };
    let gid = db.save_group(None, &g).unwrap();
    let a = node("a.example", "first");
    let b = node("b.example", "second");
    let q = Quota {
        total: Some(85),
        ..Quota::default()
    };
    let import = |nodes, protected: &HashSet<Id>| db.import(gid, nodes, true, protected, Some(&q));
    let diff = import(vec![a.clone(), b, a.clone()], &HashSet::new()).unwrap();
    let id = diff.added[0];
    assert_eq!(diff.added.len(), 2);
    assert_eq!(db.groups().unwrap()[0].quota, q);
    let traffic = vec![
        (Subject::Profile(id), Bytes { up: 10, down: 15 }),
        (Subject::App("APP.exe".into()), Bytes { up: 10, down: 15 }),
    ];
    db.record(5, &traffic).unwrap();
    db.record(80, &traffic).unwrap();
    let rotated = node("a.example", "rotated");
    assert_eq!(
        import(vec![rotated.clone()], &HashSet::from([id])),
        Err(Error::Busy)
    );
    assert_eq!(db.get_profile(id).unwrap().1, a);
    let diff = import(vec![rotated.clone()], &HashSet::new()).unwrap();
    assert_eq!(diff.updated, [id]);
    assert_eq!(diff.removed.len(), 1);
    assert_eq!(db.get_profile(id).unwrap().1, rotated);
    let info = &db.profiles(gid, 0, 1).unwrap()[0];
    assert_eq!((info.upload, info.download), (20, 30));
    let session = Subject::Profile(id);
    assert_eq!(db.history(&session, 0, 120).unwrap().len(), 2);
    db.maintain(50 * 3600, 90).unwrap();
    db.maintain(50 * 3600, 90).unwrap();
    let rolled = db.history(&session, 0, 120).unwrap();
    assert_eq!(
        (rolled.len(), rolled[0].bytes.down, rolled[0].seconds),
        (1, 30, 3600)
    );
    db.reset_traffic(id).unwrap();
    assert!(db.history(&session, 0, 120).unwrap().is_empty());
    assert_eq!(
        db.history(&Subject::App("app.EXE".into()), 0, 120)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn ranked_subject_totals_have_stable_pages_and_disjoint_scopes() {
    use TrafficScope::*;
    let db = Store::memory().unwrap();
    let a = Subject::App("a.exe".into());
    let b = Subject::App("b.exe".into());
    let c = Subject::App("C.exe".into());
    let p = Subject::Profile(0);
    let bytes = Bytes { up: 10, down: 20 };
    db.record(
        10,
        &[
            (a.clone(), bytes),
            (b.clone(), bytes),
            (c.clone(), bytes),
            (p.clone(), bytes),
        ],
    )
    .unwrap();
    db.record(90, &[(c, bytes)]).unwrap();
    let top = db.traffic(Apps, 0, 120, 0, 2).unwrap();
    assert!(top.has_more);
    assert_eq!(
        top.rows[0],
        TrafficRow {
            subject: Subject::App("c.exe".into()),
            last_bucket: 60,
            bytes: Bytes { up: 20, down: 40 }
        }
    );
    assert_eq!(top.rows[1].subject, a);
    let last = db.traffic(Apps, 0, 120, 2, 2).unwrap();
    assert!(!last.has_more);
    assert_eq!(last.rows[0].subject, b);
    assert_eq!(
        db.traffic(Profiles, 0, 120, 0, 3).unwrap().rows[0].subject,
        p
    );
    assert!(db.traffic(Profiles, 60, 120, 0, 3).unwrap().rows.is_empty());
    assert!(db.traffic(Profiles, 120, 60, 0, 3).is_err());
    assert!(db.traffic(Apps, 0, 120, 0, 501).is_err());
    db.maintain(50 * 3600, 90).unwrap();
    let rolled = db.traffic(Apps, 0, 120, 0, 2).unwrap();
    assert_eq!(rolled.rows[0].bytes, top.rows[0].bytes);
    assert_eq!(rolled.rows[0].last_bucket, 0);
}

#[test]
fn disk_records_backup_and_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("core.db");
    let bak = dir.path().join("copy.db");
    let make = || Vault::new(Zeroizing::new([15; 32]));
    let db = Store::open(&path, make()).unwrap();
    let token = "test-credential-not-for-logs";
    let gid = db
        .save_group(
            None,
            &Group {
                subscription: Some(Secret(format!("https://host.example/{token}"))),
                ..group("test")
            },
        )
        .unwrap();
    let a = db
        .save_profile(None, gid, node("a.example", token))
        .unwrap();
    let b = db
        .save_profile(None, gid, node("b.example", "another"))
        .unwrap();
    db.backup(&bak).unwrap();
    assert_eq!(db.backup(&bak), Err(Error::Conflict));
    db.checkpoint().unwrap();
    drop(db);
    for f in [&path, &bak] {
        let bytes = std::fs::read(f).unwrap();
        assert!(!bytes.windows(token.len()).any(|w| w == token.as_bytes()));
        assert!(matches!(
            Store::open(f, Vault::ephemeral().unwrap()),
            Err(Error::SecretProtection)
        ));
        assert_eq!(
            Store::open(f, make())
                .unwrap()
                .get_profile(a)
                .unwrap()
                .1
                .settings["password"],
            token
        );
    }
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE profiles SET body=(SELECT body FROM profiles WHERE id=?) WHERE id=?",
            [a, b],
        )
        .unwrap();
    assert_eq!(
        Store::open(&path, make())
            .unwrap()
            .get_profile(b)
            .unwrap_err(),
        Error::SecretProtection
    );
}
