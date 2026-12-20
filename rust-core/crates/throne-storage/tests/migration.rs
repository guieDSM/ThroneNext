use rusqlite::Connection;
use std::path::Path;
use throne_model::*;
use throne_storage::Store;

fn fixture(path: &Path, stats: &Path) {
    let db = Connection::open(path).unwrap();
    db.execute_batch(r#"
        CREATE TABLE entity_ids(profile_last_id INTEGER,group_last_id INTEGER,route_profile_last_id INTEGER,otp_profile_last_id INTEGER);
        INSERT INTO entity_ids VALUES(55,42,56,15);
        CREATE TABLE groups(id INTEGER PRIMARY KEY,name TEXT,archive INTEGER,url TEXT,sub_last_update INTEGER,
            front_proxy_id INTEGER,landing_proxy_id INTEGER,profiles_json TEXT);
        INSERT INTO groups VALUES(0,'Main',0,'https://example.org/sub?token=fixture',24,6,-1,'[7,1,5]'),(1,'Next',1,'',0,-1,-1,'[6]');
        CREATE TABLE groups_order(group_id INTEGER,display_order INTEGER);
        INSERT INTO groups_order VALUES(0,1),(1,0);
        CREATE TABLE profiles(id INTEGER PRIMARY KEY,name TEXT,gid INTEGER,type TEXT,outbound_json TEXT,traffic_up INTEGER,
            traffic_dl INTEGER,latency INTEGER,latency_at INTEGER,dl_speed TEXT);
        INSERT INTO profiles VALUES
            (1,'Chain',0,'chain','{"type":"chain","list":[7,6]}',0,0,0,0,''),
            (5,'Old',0,'custom','{"type":"custom","config":"{}"}',0,0,0,0,''),
            (6,'B',1,'http','{"type":"http","server":"example.org","server_port":8080}',5,1,54,160,''),
            (7,'A',0,'socks','{"type":"socks","server":"example.com","server_port":1080,"password":"test_fixture"}',7,23,20,120,'12.5 KiB/s');
        CREATE TABLE route_profiles(id INTEGER PRIMARY KEY,name TEXT,default_outbound_id INTEGER,is_raw INTEGER,raw_route TEXT,prevent_modifications INTEGER);
        INSERT INTO route_profiles VALUES(0,'Default',-1,0,'',0),(2,'Raw',-1,1,'{"final":"direct","rules":[]}',1),(5,'Unknown',5,0,'',0);
        CREATE TABLE route_rules(route_profile_id INTEGER,rule_order INTEGER,type INTEGER,name TEXT,domain_suffix_json TEXT,
            port_json TEXT,ip_is_private INTEGER,outbound_id INTEGER,action TEXT,sniff_override_dest INTEGER);
        INSERT INTO route_rules VALUES(0,0,2,'Simple','[]','[]',0,-2,'route',0),
            (0,1,0,'Selective','["example.com"]','["443"]',0,7,'route',0);
        CREATE TABLE otp_profiles(id INTEGER PRIMARY KEY,sort_order INTEGER,name TEXT,issuer TEXT,secret TEXT,type INTEGER,
            algorithm INTEGER,digits INTEGER,period INTEGER,counter INTEGER);
        INSERT INTO otp_profiles VALUES (8,0,'Alice','Example','GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',1,0,6,30,0);
        CREATE TABLE settings(key TEXT PRIMARY KEY,value TEXT);
        INSERT INTO settings VALUES('inbound_socks_port','9000'),('test_concurrent','99999'),('unknown','fixture'),('sub_auto_update','600');
    "#).unwrap();
    let stats = Connection::open(stats).unwrap();
    stats.execute_batch("CREATE TABLE config_traffic_minute(profile_id INTEGER,bucket_start INTEGER,up INTEGER,down INTEGER);
        INSERT INTO config_traffic_minute VALUES(7,120,2,7);
        CREATE TABLE app_traffic_hour(process_name TEXT,bucket_start INTEGER,up INTEGER,down INTEGER);
        INSERT INTO app_traffic_hour VALUES('App.exe',3600,3,4);").unwrap();
}

#[test]
fn import_preserves_ids_order_counters_and_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("throne.db");
    let stats = tmp.path().join("throne_stats.db");
    fixture(&source, &stats);
    let original = std::fs::read(&source).unwrap();
    let target = Store::memory().unwrap();
    let r = target.migrate(&source, Some(&stats)).unwrap();
    assert_eq!(std::fs::read(&source).unwrap(), original);
    assert_eq!(
        r,
        Migration {
            groups: 2,
            profiles: 3,
            routes: 2,
            otp: 1,
            settings: 2,
            quarantined: 2,
            traffic_rows: 2
        }
    );
    assert_eq!(target.migration().unwrap(), Some(r));
    assert_eq!(target.groups().unwrap()[0].id, 1);
    assert_eq!(target.get_group(0).unwrap().front, Some(6));
    let rows = target.profiles(0, 0, 10).unwrap();
    assert_eq!(
        (
            rows[0].id,
            rows[0].download,
            rows[0].download_bps,
            rows[0].latency_at
        ),
        (7, 23, Some(12800), 120)
    );
    assert_eq!(target.get_profile(1).unwrap().1.kind, Protocol::Chain);
    assert_eq!(target.get_profile(5).unwrap_err(), Error::NotFound);
    let r = target.get_route(0).unwrap();
    assert_eq!(r.rules.len(), 1);
    assert_eq!(r.rules[0].outbound, Some(Target::Profile(7)));
    assert_eq!(r.rules[0].port, [443]);
    assert!(target.get_route(2).unwrap().prevent_modifications);
    assert_eq!(target.settings().unwrap().mixed_port, 9000);
    assert_eq!(
        target.settings().unwrap().test_concurrency,
        Settings::default().test_concurrency
    );
    assert_eq!(target.otp_code(8).unwrap().code.0, "755224");
    assert_eq!(
        target.history(&Subject::Profile(7), 0, 1000).unwrap()[0].bytes,
        Bytes { up: 2, down: 7 }
    );
    assert_eq!(
        target
            .history(&Subject::App("APP.exe".into()), 0, 4000)
            .unwrap()[0]
            .bytes,
        Bytes { up: 3, down: 4 }
    );
    assert_eq!(
        target
            .save_profile(None, 0, target.get_profile(7).unwrap().1)
            .unwrap(),
        56
    );
    assert_eq!(target.migrate(&source, None), Err(Error::Conflict));
}

#[test]
fn old_geo_tags_link_to_packaged_assets_and_remote_urls_wait_for_approval() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("throne.db");
    fixture(&source, &tmp.path().join("stats.db"));
    Connection::open(&source).unwrap().execute_batch(r#"
        ALTER TABLE route_rules ADD COLUMN rule_set_json TEXT DEFAULT '[]';
        UPDATE route_rules SET rule_set_json='["geosite-cn","geoip-us","https://example.org/ads.srs?key=fixture"]' WHERE rule_order=1;
        INSERT INTO settings VALUES('adblock_enable','1');
    "#).unwrap();
    let store = Store::memory().unwrap();
    store.migrate(&source, None).unwrap();
    let r = store.get_route(0).unwrap();
    assert_eq!(
        r.rules[0].rule_set,
        ["geosite-cn", "geoip-us", "legacy-https-1"]
    );
    assert_eq!(r.rule_set[0].file, "geosite-cn.srs");
    assert_eq!(r.rule_set[1].file, "geoip-us.srs");
    assert!(r.rule_set[2].file.is_empty());
    assert!(!format!("{r:?}").contains("key=fixture"));
    assert_eq!(store.export_route(0, false), Err(Error::NotFound));
    assert_eq!(
        store.settings().unwrap().adblock.as_deref(),
        Some("throne-adblocksingbox.srs")
    );
}

#[test]
fn archive_lists_without_decrypting_and_returns_utf8_chunks_on_request() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("throne.db");
    fixture(&input, &tmp.path().join("stats.db"));
    let original = "🔐".repeat(262_145);
    Connection::open(&input)
        .unwrap()
        .execute(
            "UPDATE settings SET value=? WHERE key='unknown'",
            [&original],
        )
        .unwrap();
    let target = Store::memory().unwrap();
    let report = target.migrate(&input, None).unwrap();
    let list = target.legacy_items(0, 500).unwrap();
    assert_eq!(
        list.iter().filter(|i| i.category.quarantined()).count() as u32,
        report.quarantined
    );
    assert_eq!(target.legacy_items(1, 1).unwrap(), list[1..2]);
    assert_eq!(target.legacy_items(0, 501), Err(Error::LimitExceeded));
    let profile = LegacyItem {
        category: LegacyCategory::Profile,
        source_id: 5,
    };
    assert!(list.contains(&profile));
    assert!(
        target
            .read_legacy(profile, 0)
            .unwrap()
            .data
            .0
            .contains("custom")
    );
    let item = LegacyItem {
        category: LegacyCategory::Settings,
        source_id: 0,
    };
    let first = target.read_legacy(item, 0).unwrap();
    assert!(!format!("{first:?}").contains('🔐'));
    let next = first.next.unwrap();
    assert_eq!(next as usize, first.data.0.len());
    assert_eq!(target.read_legacy(item, next - 1), Err(Error::InvalidInput));
    let second = target.read_legacy(item, next).unwrap();
    assert_eq!(second.next, None);
    let json = format!("{}{}", first.data.0, second.data.0);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&json).unwrap()["unknown"],
        original
    );
    assert_eq!(target.read_legacy(item, u32::MAX), Err(Error::InvalidInput));
    assert_eq!(
        target.read_legacy(
            LegacyItem {
                source_id: 100,
                ..item
            },
            0
        ),
        Err(Error::NotFound)
    );
}

#[test]
fn independent_schedules_and_disabled_inbounds_survive_migration() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("throne.db");
    fixture(&input, &tmp.path().join("stats.db"));
    Connection::open(&input).unwrap().execute_batch("
        ALTER TABLE groups ADD COLUMN info TEXT;
        ALTER TABLE groups ADD COLUMN auto_clear_unavailable INTEGER DEFAULT 0;
        UPDATE groups SET info='upload=5; download=6; total=100; expire=4000', auto_clear_unavailable=1 WHERE id=0;
        UPDATE settings SET value='-360' WHERE key='sub_auto_update';
        INSERT INTO settings VALUES ('route_auto_update','1440'), ('disable_mixed_inbound','true'),
            ('random_inbound_port','true'),('vpn_ipv6','false'),('vpn_tun_ipv6_cidr','fdfe:dcba:9876::1/96'),
            ('vpn_impl','gvisor'), ('vpn_strict_route','0'),('enable_tun_routing','1');
    ").unwrap();
    let db = Store::memory().unwrap();
    db.migrate(&input, None).unwrap();
    let s = db.settings().unwrap();
    assert_eq!((s.refresh_minutes, s.route_refresh_minutes), (0, 1440));
    assert_eq!(db.groups().unwrap()[1].quota.total, Some(100));
    assert!(db.get_group(0).unwrap().auto_clear_unavailable);
    assert!(!s.mixed_enabled);
    assert_eq!(s.mixed_port, 0);
    assert_eq!(s.tun.ipv6, None);
    assert_eq!(s.tun.stack, Stack::Gvisor);
    assert!(!s.tun.strict);
    assert!(s.tun.bypass_direct);
    let id = db
        .save_route(
            None,
            &Route {
                name: "Remote".into(),
                remote_url: Some(Secret("https://example.com/route".into())),
                auto_update: true,
                ..Route::default()
            },
        )
        .unwrap();
    assert!(db.due_sources(100_000, 0, 0).unwrap().is_empty());
    assert_eq!(db.due_sources(100_000, 0, 1440).unwrap(), [(true, id)]);
    assert_eq!(db.due_sources(100_000, 360, 0).unwrap(), [(false, 0)]);
    assert!(db.due_sources(100, 360, 1440).unwrap().is_empty());
}

#[test]
fn legacy_dns_answers_and_time_sync_use_typed_settings() {
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("throne.db");
    fixture(&input, &tmp.path().join("stats.db"));
    Connection::open(&input).unwrap().execute_batch(r#"
        INSERT INTO settings VALUES ('dns_final_out','direct'), ('direct_dns_strategy','ipv6_only'),
            ('remote_dns_strategy','prefer_ipv4'), ('direct_dns','tls://77.88.8.8:853'),
            ('dns_disable_cache','true'),('enable_dns_server','true'),('dns_server_listen_port','10053'),
            ('dns_v6_resp',''), ('dns_server_rules','["domain:site.example"]'),
            ('enable_ntp','true'),('ntp_server_address','ntp.example'),('ntp_interval','5m'),
            ('ntp_outbound','proxy'),('use_mozilla_certs','true');
    "#).unwrap();
    let db = Store::memory().unwrap();
    db.migrate(&input, None).unwrap();
    let s = db.settings().unwrap();
    assert!(s.mozilla_certs);
    assert_eq!(
        s.ntp.unwrap(),
        Ntp {
            server: "ntp.example".into(),
            port: 123,
            interval_secs: 300,
            via_proxy: true
        }
    );
    assert_eq!(s.dns.direct, "tls://common.dot.dns.yandex.net:853");
    assert_eq!(s.dns.strategy, DnsStrategy::Ipv6Only);
    assert_eq!(s.dns.cache_capacity, 0);
    assert_eq!(s.dns.listen_port, Some(10053));
    assert_eq!(s.dns.answers[0].ipv6, None);
}

#[test]
fn import_global_tls_settings_and_keep_profile_exceptions() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("throne.db");
    fixture(&source, &tmp.path().join("stats.db"));
    Connection::open(&source).unwrap().execute_batch(r#"
        INSERT INTO settings VALUES ('tls_tricks_default_on','true'),('fragment_default_on','true'),
            ('utlsFingerprint','chrome'),('fragment_implementation','custom'),
            ('fragment_size','8-90'),('fragment_sleep','3-6');
        UPDATE profiles SET outbound_json='{"type":"http","server":"example.org","server_port":443,
            "bind_interface":"Wi-Fi","tls":{"enabled":true,"fragment":false,"tls_tricks":{"mixedcase_sni":false}}}' WHERE id=6;
    "#).unwrap();
    let db = Store::memory().unwrap();
    assert_eq!(db.migrate(&source, None).unwrap().settings, 8);
    let s = db.settings().unwrap();
    assert_eq!(
        s.tls,
        TlsDefaults {
            fragment: true,
            mixedcase_sni: true,
            fingerprint: Some("chrome".into()),
            custom_fragment: Some(CustomFragment {
                size_bytes: [8, 90],
                sleep_ms: [3, 6]
            })
        }
    );
    let p = db.get_profile(6).unwrap().1;
    assert_eq!(p.settings["tls"]["tls_tricks"]["mixedcase_sni"], false);
    assert_eq!(p.settings["bind_interface"], "Wi-Fi");
}

#[test]
fn warp_uses_fresh_ids_and_keeps_secrets_in_a_wireguard_profile() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("throne.db");
    fixture(&source, &tmp.path().join("stats.db"));
    let src = Connection::open(&source).unwrap();
    src.execute_batch(
        r#"
        UPDATE profiles SET id=78 WHERE id=5;
        INSERT INTO settings VALUES ('enable_warp','true'),
            ('warp_ifc_addrs','["172.16.0.2/32","fd00::2/128"]'),
            ('warp_ep','[2001:db8::53]:2410'),('warp_reserved','["1","128","255"]'),
            ('warp_private_key','AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE='),
            ('warp_public_key','AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=');
    "#,
    )
    .unwrap();
    for enabled in [true, false] {
        let db = Store::memory().unwrap();
        let r = db.migrate(&source, None).unwrap();
        assert_eq!((r.profiles, r.groups, r.settings), (4, 3, 8));
        let (gid, p) = db.get_profile(79).unwrap();
        assert_eq!(gid, 43);
        assert_eq!(p.kind, Protocol::Wireguard);
        assert!(!format!("{p:?}").contains("AQEBAQ"));
        assert_eq!(db.settings().unwrap().warp, enabled.then_some(79));
        assert_eq!(db.get_group(gid).unwrap().archived, !enabled);
        let peer = &p.settings["peers"][0];
        assert_eq!(peer["address"], "2001:db8::53");
        assert_eq!(peer["port"], 2410);
        assert_eq!(peer["reserved"], serde_json::json!([1, 128, 255]));
        if enabled {
            assert_eq!(
                db.save_profile(Some(79), gid, db.get_profile(7).unwrap().1),
                Err(Error::Conflict)
            );
            assert_eq!(db.get_profile(79).unwrap().1.kind, Protocol::Wireguard);
        }
        src.execute(
            "UPDATE settings SET value='false' WHERE key='enable_warp'",
            [],
        )
        .unwrap();
    }
    src.execute_batch(
        "UPDATE settings SET value='true' WHERE key='enable_warp';
        UPDATE settings SET value='[256]' WHERE key='warp_reserved';",
    )
    .unwrap();
    let db = Store::memory().unwrap();
    assert_eq!(db.migrate(&source, None), Err(Error::InvalidInput));
    assert!(db.groups().unwrap().is_empty());
}

#[test]
fn authentication_must_migrate_as_a_unit() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("throne.db");
    fixture(&source, &tmp.path().join("stats.db"));
    let store = Store::memory().unwrap();
    let add = |key: &str, value: &str| {
        Connection::open(&source)
            .unwrap()
            .execute("INSERT INTO settings VALUES(?,?)", [key, value])
            .unwrap();
    };
    add("inbound_auth", "1");
    add("inbound_user", "owner");
    assert_eq!(store.migrate(&source, None), Err(Error::InvalidInput));
    assert!(store.groups().unwrap().is_empty());
    add("inbound_pass", "fixture-only");
    assert_eq!(store.migrate(&source, None).unwrap().settings, 5);
    let settings = store.settings().unwrap();
    assert!(!format!("{settings:?}").contains("fixture-only"));
    let auth = settings.mixed_auth.unwrap();
    assert_eq!(auth.username.0, "owner");
    assert_eq!(auth.password.0, "fixture-only");
}

#[test]
fn late_error_rolls_back_everything_and_views_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("throne.db");
    let stats = tmp.path().join("throne_stats.db");
    fixture(&source, &stats);
    Connection::open(&stats)
        .unwrap()
        .execute("UPDATE app_traffic_hour SET up=-1", [])
        .unwrap();
    let store = Store::memory().unwrap();
    assert_eq!(
        store.migrate(&source, Some(&stats)),
        Err(Error::InvalidInput)
    );
    assert!(store.groups().unwrap().is_empty());
    assert!(store.routes().unwrap().is_empty());
    assert!(store.list_otp().unwrap().is_empty());
    assert_eq!(store.settings().unwrap(), Settings::default());
    assert_eq!(store.migration().unwrap(), None);
    assert!(store.migrate(&source, None).is_ok());
    Connection::open(&source)
        .unwrap()
        .execute("CREATE VIEW extra AS SELECT 1", [])
        .unwrap();
    assert_eq!(
        Store::memory().unwrap().migrate(&source, None),
        Err(Error::InvalidInput)
    );
}
