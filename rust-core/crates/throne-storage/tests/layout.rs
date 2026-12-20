//! Desktop tables with all columns, as written by the Qt repositories.
use rusqlite::Connection;
use throne_model::*;
use throne_storage::Store;

#[test]
fn complete_desktop_schema_preserves_order_rules_and_stats() {
    let tmp = tempfile::tempdir().unwrap();
    let main = tmp.path().join("throne.db");
    let stats = tmp.path().join("throne_stats.db");
    {
        let src = Connection::open(&main).unwrap();
        src.execute_batch(include_str!("fixtures/legacy.sql"))
            .unwrap();
        src.execute_batch(r#"
            INSERT INTO entity_ids DEFAULT VALUES;
            INSERT INTO groups (id,name,profiles_json) VALUES(0,'Local','[3,2,0,1]');
            INSERT INTO groups_order VALUES(0,0);
            INSERT INTO profiles (id,type,name,gid,outbound_json) VALUES
                (0,'direct','Local',0,'{"type":"direct","bind_interface":"Wi-Fi","reuse_addr":true}'),
                (1,'socks','Socks',0,'{"type":"socks","server":"127.0.0.1","server_port":1090,"uot":true}'),
                (2,'wireguard','WG',0,'{"type":"wireguard","address":["10.0.0.2/32"],"worker_count":1,"inet4_bind_address":"192.0.2.100",
                    "private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","peers":[{"address":"example.net","port":2408,
                    "public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=","reserved":[1,2,3]}]}'),
                (3,'autoselector','Automatic',0,'{"type":"autoselector","gid":0,"name_filter":"","country_filter":"",
                    "exclude_unavailable":true,"pool_cap":1000,"build_limit":300,"result_validity_mins":1440,
                    "test_url":"","connectivity_url":"","interval_sec":300,"bench_interval_sec":600,"watch_interval_sec":15,
                    "active_size":8,"sampling":10,"tolerance_ms":300,"max_rtt_ms":0,"expected":3,"dial_retries":2,
                    "interrupt_on_switch":true,"balance":false,"balance_mode":"rotate","balance_interval_sec":30,"pinned_id":-1}');
            INSERT INTO route_profiles (id,name) VALUES(0,'Default');
            INSERT INTO route_rules (route_profile_id,rule_order,action,sniffers_json,sniff_override_dest,strategy) VALUES
                (0,0,'sniff','["tls","http"]',1,''), (0,1,'resolve','[]',0,'prefer_ipv4');
            INSERT INTO route_rules VALUES(
                0,2,'Full',0,'4','tcp','tls','["mixed-in"]','["domain.example"]','[".example.org"]',
                '["keyword"]','["site[0-9]+"]','["10.0.0.1"]',1,'["192.0.2.1/24"]',0,
                '["1234"]','["2000:3000"]','["443"]','["8000:8080"]','["app.exe"]','["C:\\bin\\app.exe"]','["app[.]exe"]',
                '["geosite-cn"]',0,1,'route','',0,'127.0.0.1','8080','[]',0,'','["test"]','["10:20:30:40:50:60"]'
            );
            INSERT INTO route_rules (route_profile_id,rule_order,action,reject_method,no_drop) VALUES(0,3,'reject','drop',1);
            INSERT INTO otp_profiles (id,name,issuer,secret) VALUES(0,'demo','test','GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
            INSERT INTO settings VALUES('inbound_socks_port','2050');
        "#).unwrap();
        let history = Connection::open(&stats).unwrap();
        history
            .execute_batch(include_str!("fixtures/legacy-stats.sql"))
            .unwrap();
        history
            .execute_batch(
                r#"
            INSERT INTO config_traffic_minute VALUES(60,1,3,8);
            INSERT INTO app_traffic_hour VALUES(3600,'APP.EXE',5,10);
            INSERT INTO config_meta VALUES(1,'Entry','Local','socks','127.0.0.1',0,120);
            INSERT INTO app_meta VALUES('app.exe','C:\bin\app.exe',60,3600);
        "#,
            )
            .unwrap();
    }
    let read = || [&main, &stats].map(|p| std::fs::read(p).unwrap());
    let before = read();
    let db = Store::memory().unwrap();
    let report = db.migrate(&main, Some(&stats)).unwrap();
    assert!(before == read());
    assert_eq!(
        report,
        Migration {
            groups: 1,
            profiles: 4,
            routes: 1,
            otp: 1,
            settings: 1,
            quarantined: 0,
            traffic_rows: 2
        }
    );
    assert_eq!(
        db.profiles(0, 0, 10)
            .unwrap()
            .iter()
            .map(|p| p.id)
            .collect::<Vec<_>>(),
        [3, 2, 0, 1]
    );
    assert_eq!(db.get_profile(1).unwrap().1.settings["udp_over_tcp"], true);
    let p = db.get_profile(2).unwrap().1;
    assert_eq!(p.settings["inet4_bind_address"], "192.0.2.100");
    assert_eq!(p.settings["workers"], 1);
    assert_eq!(db.get_profile(3).unwrap().1.settings["mode"], "throne");
    let route = db.get_route(0).unwrap();
    assert_eq!(route.rules.len(), 4);
    assert_eq!(route.rules[0].sniffer, ["tls", "http"]);
    assert!(route.rules[0].override_destination);
    assert_eq!(route.rules[1].strategy.as_deref(), Some("prefer_ipv4"));
    let r = &route.rules[2];
    assert_eq!((r.ip_version, r.override_port), (Some(4), Some(8080)));
    assert_eq!(r.wifi_ssid, ["test"]);
    assert_eq!(r.source_ip_cidr[0].to_string(), "10.0.0.1/32");
    assert_eq!(r.ip_cidr[0].to_string(), "192.0.2.0/24");
    assert_eq!(r.outbound, Some(Target::Profile(1)));
    assert!(route.rules[3].no_drop);
    assert_eq!(
        db.history(&Subject::Profile(1), 0, 180).unwrap()[0].bytes,
        Bytes { up: 3, down: 8 }
    );
    assert_eq!(
        db.history(&Subject::App("app.exe".into()), 0, 7200)
            .unwrap()[0]
            .bytes,
        Bytes { up: 5, down: 10 }
    );
}
