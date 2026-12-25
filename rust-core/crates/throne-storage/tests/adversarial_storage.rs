use rusqlite::Connection;
use serde_json::json;
use std::{fs, path::Path};
use throne_config::from_value;
use throne_model::*;
use throne_storage::{Store, Vault};
use zeroize::Zeroizing;

fn socks_profile(host: &str, name: &str) -> Profile {
    from_value(json!({
        "type": "socks",
        "tag": name,
        "server": host,
        "server_port": 1080,
        "password": "secret"
    }))
    .unwrap()
}

fn live_profile_names(store: &Store, gid: Id) -> Vec<String> {
    store
        .profiles(gid, 0, 100)
        .unwrap()
        .into_iter()
        .map(|p| p.name)
        .collect()
}

#[test]
fn hostile_backup_bitflips_truncation_scope_swap_never_corrupts_live_db() {
    let dir = tempfile::tempdir().unwrap();
    let live_path = dir.path().join("core.db");
    let snap_path = dir.path().join("copy-100.db");
    let key = Zeroizing::new([0x42u8; 32]);
    let store = Store::open(&live_path, Vault::new(key.clone())).unwrap();
    store.defaults().unwrap();
    let gid = store.groups().unwrap()[0].id;
    store
        .save_profile(None, gid, socks_profile("93.184.216.34", "BeforeSnap"))
        .unwrap();

    let valid_proof = store.create_snapshot(&snap_path, 100).unwrap();
    let valid_db = fs::read(&snap_path).unwrap();

    // Mutate live DB after snapshot so we can prove failed restores never corrupt or alter live state.
    store
        .save_profile(None, gid, socks_profile("198.51.100.5", "SentinelLive"))
        .unwrap();
    let assert_live_intact = || {
        let names = live_profile_names(&store, gid);
        assert_eq!(names, vec!["BeforeSnap", "SentinelLive"]);
    };

    // 1. Bit-flip EVERY byte of the AEAD proof (nonce, ciphertext, tag).
    for i in 0..valid_proof.len() {
        let mut flipped = valid_proof.clone();
        flipped[i] ^= 0x01 << (i % 8);
        let res = store.restore_snapshot(&snap_path, 100, &flipped, &BackupPart::ALL, || Ok(()));
        assert_eq!(
            res,
            Err(Error::SecretProtection),
            "bit-flip at proof byte {i} must be rejected"
        );
    }
    assert_live_intact();

    // 2. Truncate AEAD proof at every prefix length.
    for len in 0..valid_proof.len() {
        let res = store.restore_snapshot(
            &snap_path,
            100,
            &valid_proof[..len],
            &BackupPart::ALL,
            || Ok(()),
        );
        assert!(res.is_err(), "truncated proof len {len} must be rejected");
    }

    // 3. Oversized proof / wrong scope / wrong snapshot timestamp (AAD binding).
    let wrong_scope = Vault::new(key).seal("group", 100, &[0u8; 32]).unwrap();
    assert_eq!(
        store.restore_snapshot(&snap_path, 100, &wrong_scope, &BackupPart::ALL, || Ok(())),
        Err(Error::SecretProtection)
    );
    assert_eq!(
        store.restore_snapshot(&snap_path, 101, &valid_proof, &BackupPart::ALL, || Ok(())),
        Err(Error::SecretProtection)
    );
    let wrong_key = Vault::new(Zeroizing::new([0x99u8; 32]))
        .seal("snapshot", 100, &[0u8; 32])
        .unwrap();
    assert_eq!(
        store.restore_snapshot(&snap_path, 100, &wrong_key, &BackupPart::ALL, || Ok(())),
        Err(Error::SecretProtection)
    );
    assert_live_intact();

    // 4. Bit-flips across the snapshot SQLite file itself (header, schema, pages, tail).
    let sample_offsets = [
        0usize,
        1,
        15,
        16,
        100,
        512,
        valid_db.len() / 3,
        valid_db.len() / 2,
        valid_db.len() - 1,
    ];
    for &off in &sample_offsets {
        let tampered_path = dir.path().join(format!("tampered-{off}.db"));
        let mut bytes = valid_db.clone();
        bytes[off] ^= 0x80;
        fs::write(&tampered_path, &bytes).unwrap();
        assert_eq!(
            store.restore_snapshot(&tampered_path, 100, &valid_proof, &BackupPart::ALL, || {
                Ok(())
            }),
            Err(Error::SecretProtection),
            "tampered snapshot at byte {off} must fail SHA-256 verification"
        );
    }

    // 5. Truncated and appended snapshot DBs.
    for cut in [0usize, 16, 100, valid_db.len() / 2, valid_db.len() - 1] {
        let trunc_path = dir.path().join(format!("trunc-{cut}.db"));
        fs::write(&trunc_path, &valid_db[..cut]).unwrap();
        assert_eq!(
            store.restore_snapshot(&trunc_path, 100, &valid_proof, &BackupPart::ALL, || Ok(())),
            Err(Error::SecretProtection)
        );
    }
    let appended_path = dir.path().join("appended.db");
    let mut appended = valid_db;
    appended.extend_from_slice(b"trailing-garbage");
    fs::write(&appended_path, &appended).unwrap();
    assert_eq!(
        store.restore_snapshot(&appended_path, 100, &valid_proof, &BackupPart::ALL, || Ok(
            ()
        )),
        Err(Error::SecretProtection)
    );

    // 6. Sidecar WAL/journal smuggling next to snapshot must be rejected.
    let wal_sidecar = dir.path().join("copy-100.db-wal");
    fs::write(&wal_sidecar, b"evil-wal").unwrap();
    assert_eq!(
        store.restore_snapshot(&snap_path, 100, &valid_proof, &BackupPart::ALL, || Ok(())),
        Err(Error::Conflict)
    );
    fs::remove_file(&wal_sidecar).unwrap();

    // 7. Invalid restore part selections (empty, duplicates, negative timestamp).
    assert_eq!(
        store.restore_snapshot(&snap_path, 100, &valid_proof, &[], || Ok(())),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        store.restore_snapshot(
            &snap_path,
            100,
            &valid_proof,
            &[BackupPart::Profiles, BackupPart::Profiles],
            || Ok(())
        ),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        store.restore_snapshot(&snap_path, -1, &valid_proof, &BackupPart::ALL, || Ok(())),
        Err(Error::InvalidInput)
    );

    assert_live_intact();

    // Finally confirm the authentic snapshot still restores cleanly.
    store
        .restore_snapshot(&snap_path, 100, &valid_proof, &BackupPart::ALL, || Ok(()))
        .unwrap();
    assert_eq!(live_profile_names(&store, gid), vec!["BeforeSnap"]);
}

fn create_legacy_schema(path: &Path) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE groups(
            id INTEGER PRIMARY KEY,
            name TEXT,
            archive INTEGER DEFAULT 0,
            url TEXT DEFAULT '',
            info TEXT DEFAULT '',
            sub_last_update INTEGER DEFAULT 0,
            front_proxy_id INTEGER DEFAULT -1,
            landing_proxy_id INTEGER DEFAULT -1,
            profiles_json TEXT DEFAULT ''
        );
        CREATE TABLE profiles(
            id INTEGER PRIMARY KEY,
            gid INTEGER,
            type TEXT,
            name TEXT,
            outbound_json TEXT,
            latency INTEGER DEFAULT 0,
            latency_at INTEGER DEFAULT 0,
            traffic_up INTEGER DEFAULT 0,
            traffic_dl INTEGER DEFAULT 0,
            test_country TEXT DEFAULT '',
            ip_out TEXT DEFAULT '',
            dl_speed TEXT DEFAULT '',
            ul_speed TEXT DEFAULT ''
        );
        CREATE TABLE route_profiles(
            id INTEGER PRIMARY KEY,
            name TEXT,
            is_raw INTEGER DEFAULT 0,
            default_outbound INTEGER DEFAULT -1,
            remote_last_update INTEGER DEFAULT 0
        );
        CREATE TABLE route_rules(
            id INTEGER PRIMARY KEY,
            route_profile_id INTEGER,
            rule_order INTEGER,
            name TEXT,
            outbound_id INTEGER,
            domain TEXT
        );
        CREATE TABLE settings(
            key TEXT PRIMARY KEY,
            value TEXT
        );",
    )
    .unwrap();
    conn
}

#[test]
fn hostile_legacy_sqlite_migration_attacks() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Empty SQLite DB (missing required tables).
    let empty_path = dir.path().join("empty.db");
    Connection::open(&empty_path).unwrap();
    assert_eq!(
        Store::memory().unwrap().migrate(&empty_path, None),
        Err(Error::InvalidInput)
    );

    // 2. Malicious VIEW and TRIGGER inside legacy schema must be rejected before reading rows.
    let view_path = dir.path().join("with-view.db");
    {
        let c = create_legacy_schema(&view_path);
        c.execute_batch("CREATE VIEW evil AS SELECT 1;").unwrap();
    }
    assert_eq!(
        Store::memory().unwrap().migrate(&view_path, None),
        Err(Error::InvalidInput)
    );

    let trigger_path = dir.path().join("with-trigger.db");
    {
        let c = create_legacy_schema(&trigger_path);
        c.execute_batch("CREATE TRIGGER evil AFTER INSERT ON groups BEGIN SELECT 1; END;")
            .unwrap();
    }
    assert_eq!(
        Store::memory().unwrap().migrate(&trigger_path, None),
        Err(Error::InvalidInput)
    );

    // 3. Negative IDs rejected cleanly.
    let neg_path = dir.path().join("neg-id.db");
    {
        let c = create_legacy_schema(&neg_path);
        c.execute("INSERT INTO groups(id,name) VALUES(-5, 'Neg')", [])
            .unwrap();
    }
    assert_eq!(
        Store::memory().unwrap().migrate(&neg_path, None),
        Err(Error::InvalidInput)
    );

    // 4. Cyclic chains (A -> B -> A, self-loop), SQL injection names, and corrupt JSON.
    let hostile_path = dir.path().join("hostile-content.db");
    {
        let c = create_legacy_schema(&hostile_path);
        let sqli_group = "'); DROP TABLE profiles; --";
        c.execute("INSERT INTO groups(id,name) VALUES(1, ?)", [sqli_group])
            .unwrap();
        // Valid simple profile with SQL-injection name.
        let valid_json = json!({
            "type": "socks",
            "tag": "node",
            "server": "93.184.216.34",
            "server_port": 1080
        })
        .to_string();
        let sqli_profile = "Robert'); DELETE FROM groups; --";
        c.execute(
            "INSERT INTO profiles(id,gid,type,name,outbound_json) VALUES(10,1,'socks',?,?)",
            [sqli_profile, &valid_json],
        )
        .unwrap();
        // Cyclic chains: 20 -> [21], 21 -> [20], self-loop 22 -> [22].
        c.execute(
            "INSERT INTO profiles(id,gid,type,name,outbound_json) VALUES(20,1,'chain','cycA','{\"list\":[21]}')",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO profiles(id,gid,type,name,outbound_json) VALUES(21,1,'chain','cycB','{\"list\":[20]}')",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO profiles(id,gid,type,name,outbound_json) VALUES(22,1,'chain','self','{\"list\":[22]}')",
            [],
        )
        .unwrap();
        // Corrupt JSON inside outbound_json.
        c.execute(
            "INSERT INTO profiles(id,gid,type,name,outbound_json) VALUES(23,1,'socks','broken','{{{not-json')",
            [],
        )
        .unwrap();
        // SQLi inside settings value.
        c.execute(
            "INSERT INTO settings(key,value) VALUES('unknown_key', ? )",
            ["' OR 1=1; DROP TABLE meta; --"],
        )
        .unwrap();
    }
    let store = Store::memory().unwrap();
    let report = store.migrate(&hostile_path, None).unwrap();
    assert_eq!(report.groups, 1);
    assert_eq!(report.profiles, 1);
    // Cyclic chains (3) + broken JSON (1) must all be quarantined, never accepted.
    assert_eq!(report.quarantined, 4);
    assert_eq!(
        store.groups().unwrap()[0].name,
        "'); DROP TABLE profiles; --"
    );
    assert_eq!(
        store.profiles(1, 0, 10).unwrap()[0].name,
        "Robert'); DELETE FROM groups; --"
    );

    // 5. BLOB value in text column must be rejected without panic.
    let blob_path = dir.path().join("blob.db");
    {
        let c = create_legacy_schema(&blob_path);
        c.execute(
            "INSERT INTO groups(id,name) VALUES(1, ?)",
            [&[0xffu8, 0x00, 0xfe, 0xaa][..]],
        )
        .unwrap();
    }
    assert_eq!(
        Store::memory().unwrap().migrate(&blob_path, None),
        Err(Error::InvalidInput)
    );

    // 6. Oversized text field (> MAX_DOCUMENT) must return LimitExceeded.
    let giant_path = dir.path().join("giant.db");
    {
        let c = create_legacy_schema(&giant_path);
        let huge = "A".repeat(MAX_DOCUMENT + 16);
        c.execute("INSERT INTO groups(id,name) VALUES(1, 'g')", [])
            .unwrap();
        c.execute(
            "INSERT INTO profiles(id,gid,type,name,outbound_json) VALUES(1,1,'socks','big',?)",
            [huge],
        )
        .unwrap();
    }
    assert_eq!(
        Store::memory().unwrap().migrate(&giant_path, None),
        Err(Error::LimitExceeded)
    );

    // 7. Corrupt legacy file (non-SQLite garbage) must fail cleanly without panic.
    let garbage_path = dir.path().join("garbage.db");
    fs::write(&garbage_path, b"not a sqlite database at all \x00\xff").unwrap();
    assert!(
        Store::memory()
            .unwrap()
            .migrate(&garbage_path, None)
            .is_err()
    );
}

#[test]
fn hostile_otp_migration_protobuf_fuzz_never_panics() {
    let store = Store::memory().unwrap();
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    // 200 deterministic mutated protobuf migration payloads (overlong varints, huge lengths, bad UTF-8).
    for round in 0..200 {
        let len = (next() as usize) % 96;
        let mut raw = vec![0u8; len];
        for b in &mut raw {
            *b = next() as u8;
        }
        if round % 5 == 0 && len >= 4 {
            // Craft length-delimited field 10 with huge varint length.
            raw[0] = 10;
            raw[1] = 0xff;
            raw[2] = 0xff;
            raw[3] = 0x7f;
        }
        let encoded = standard64(&raw);
        let uri = format!("otpauth-migration://offline?data={encoded}");
        let _ = store.import_otp_batch(&uri);
    }

    // Explicit non-canonical varint and oversized payload rejected cleanly.
    let overlong_varint = standard64(&[10, 0x80, 0x00]);
    assert!(
        store
            .import_otp_batch(&format!(
                "otpauth-migration://offline?data={overlong_varint}"
            ))
            .is_err()
    );
    assert!(store.list_otp().unwrap().is_empty());
}

#[test]
fn backup_and_restore_on_long_path_over_260_chars() {
    let temp = tempfile::tempdir().unwrap();
    let mut dir = temp.path().to_path_buf();
    let mut idx = 0usize;
    while dir.to_str().unwrap().len() < 265 {
        dir.push(format!("snap-dir-{idx:02}-{}", "s".repeat(28)));
        idx += 1;
    }
    assert!(dir.to_str().unwrap().len() >= 260);
    let native_dir = host_path(&dir).unwrap();
    fs::create_dir_all(&native_dir).unwrap();

    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Ok(native) = host_path(&self.0) {
                let _ = fs::remove_dir_all(native);
            }
        }
    }
    let _cleanup = Cleanup(dir.clone());

    let live_path = dir.join("core.db");
    let snap_path = dir.join("copy-555.db");
    let key = Zeroizing::new([0x5au8; 32]);
    let store = Store::open(&live_path, Vault::new(key)).unwrap();
    store.defaults().unwrap();
    let gid = store.groups().unwrap()[0].id;
    store
        .save_profile(None, gid, socks_profile("93.184.216.34", "LongPathNode"))
        .unwrap();

    let proof = store.create_snapshot(&snap_path, 555).unwrap();
    store
        .save_profile(None, gid, socks_profile("198.51.100.9", "AfterLongSnap"))
        .unwrap();
    assert_eq!(
        live_profile_names(&store, gid),
        vec!["LongPathNode", "AfterLongSnap"]
    );

    store
        .restore_snapshot(&snap_path, 555, &proof, &BackupPart::ALL, || Ok(()))
        .unwrap();
    assert_eq!(live_profile_names(&store, gid), vec!["LongPathNode"]);
}
