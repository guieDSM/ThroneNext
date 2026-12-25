use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};
use throne_config::*;
use throne_model::*;

#[derive(Default)]
struct TestStore {
    profiles: BTreeMap<Id, Profile>,
    group: Group,
}
impl TestStore {
    fn insert(&mut self, id: Id, doc: Value) {
        self.profiles.insert(id, from_value(doc).unwrap());
    }
}
impl Catalog for TestStore {
    fn profile(&self, id: Id) -> Result<(Id, Profile)> {
        self.profiles
            .get(&id)
            .cloned()
            .map(|p| (0, p))
            .ok_or(Error::NotFound)
    }
    fn group(&self, _: Id) -> Result<Group> {
        Ok(self.group.clone())
    }
    fn members(&self, _: Id) -> Result<Vec<ProfileInfo>> {
        Ok(self
            .profiles
            .iter()
            .map(|(&id, p)| ProfileInfo {
                id,
                group_id: 0,
                name: p.name.clone(),
                kind: p.kind,
                server: None,
                port: None,
                latency_ms: Some(10 - id as i32),
                latency_at: 0,
                upload: 0,
                download: 0,
                country: None,
                exit_ip: None,
                download_bps: None,
                upload_bps: None,
            })
            .collect())
    }
}
struct Ports(u16);
impl PortAllocator for Ports {
    fn reserve(&mut self, preferred: u16) -> Result<u16> {
        self.0 += 1;
        Ok(if preferred == 0 { self.0 } else { preferred })
    }
    fn secret(&self) -> Result<Secret> {
        Ok(Secret(format!("fixture-{}", self.0)))
    }
}

fn chain() -> TestStore {
    let mut db = TestStore::default();
    db.insert(
        1,
        json!({"type":"socks","server":"first.example","server_port":1080}),
    );
    db.insert(2,json!({"protocol":"vless","settings":{"address":"second.example","port":443,
        "id":"8ff31c7b-2255-4274-850d-7e97f3b50792","encryption":"none"},"streamSettings":{"security":"tls","network":"xhttp",
        "tlsSettings":{"serverName":"second.example"},"xhttpSettings":{"path":"/channel","mode":"auto"}}}));
    db.insert(
        3,
        json!({"type":"trojan","server":"third.example","server_port":443,"password":"fixture",
        "tls":{"enabled":true},"transport":{"type":"ws","path":"/websocket"}}),
    );
    db.insert(4, json!({"type":"chain","list":[1,2,3]}));
    db
}
fn plan(db: &TestStore, id: Id) -> Plan {
    compile(
        db,
        &mut Ports(15000),
        &Settings::default(),
        &Start {
            profile_id: id,
            ..Start::default()
        },
        &Route {
            name: "Default".into(),
            ..Route::default()
        },
    )
    .unwrap()
}

#[test]
fn adblock_is_inserted_before_routing_but_never_injected_into_raw_routes() {
    let s = Settings {
        adblock: Some("ads.srs".into()),
        ..Default::default()
    };
    let start = Start {
        profile_id: 1,
        ..Default::default()
    };
    let mut route = Route {
        name: "fixture".into(),
        rules: vec![
            Rule {
                action: Action::Sniff,
                ..Default::default()
            },
            Rule {
                outbound: Some(Target::DIRECT),
                domain: vec!["test.example".into()],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let build = |route: &Route| {
        compile(&chain(), &mut Ports(15000), &s, &start, route)
            .unwrap()
            .sing["route"]
            .clone()
    };
    let native = build(&route);
    let rules = native["rules"].as_array().unwrap();
    let index = rules
        .iter()
        .position(|rule| rule["action"] == "route")
        .unwrap();
    assert_eq!(rules[index - 1]["rule_set"][0], "throne-adblocksingbox");
    assert_eq!(rules[index - 1]["action"], "reject");
    assert_eq!(native["rule_set"][0]["path"], "rules/ads.srs");
    route.raw = true;
    assert!(build(&route).get("rule_set").is_none());
}

#[test]
fn scoped_dns_answers_never_degenerate_into_unconditional_rules() {
    let mut entry = DnsAnswer {
        selectors: vec![
            "domain:EXAMPLE.org".into(),
            "suffix:dept.test".into(),
            "ruleset:local".into(),
        ],
        ipv4: Some("127.0.0.1".parse().unwrap()),
        ipv6: Some("::1".parse().unwrap()),
    };
    let route = Route {
        rule_set: vec![RuleSet {
            tag: "local".into(),
            file: "local.srs".into(),
            origin: None,
        }],
        ..Route::default()
    };
    let make = |entry: &DnsAnswer, route: &Route| {
        throne_routing::answer_rules(std::slice::from_ref(entry), Some(route))
    };
    assert!(make(&entry, &Route::default()).is_err());
    let rules = make(&entry, &route).unwrap();
    assert_eq!(rules.len(), 4);
    assert_eq!(rules[0]["rule_set"][0], "local");
    assert!(rules[0].get("domain").is_none());
    assert_eq!(rules[2]["domain"][0], "example.org");
    assert_eq!(rules[2]["domain_suffix"][0], "dept.test");
    assert_eq!(rules[3]["answer"], "*. 60 IN AAAA ::1");
    for s in [
        "",
        " # comment",
        "processName:unknown",
        "ip:192.0.2.1",
        "regex:(",
    ] {
        entry.selectors = vec![s.into()];
        assert!(make(&entry, &route).is_err());
    }
}

fn advanced_dns_plan() -> Plan {
    let settings = Settings {
        dns: Dns {
            listen_port: Some(53),
            direct: "1.1.1.1".into(),
            remote: "https://resolver.example/dns-query".into(),
            strategy: DnsStrategy::Auto,
            final_server: DnsFinal::Direct,
            answers: vec![DnsAnswer {
                selectors: vec!["domain:test.example".into(), "suffix:dept.example".into()],
                ipv4: Some("127.0.0.1".parse().unwrap()),
                ipv6: Some("::1".parse().unwrap()),
            }],
            fake_ip: true,
            disable_expire: true,
            ..Dns::default()
        },
        ntp: Some(Ntp {
            server: "time.example".into(),
            port: 123,
            interval_secs: 1800,
            via_proxy: false,
        }),
        mozilla_certs: true,
        ..Settings::default()
    };
    let start = Start {
        profile_id: 1,
        system_dns: true,
        tun: true,
        ..Start::default()
    };
    let route = Route {
        name: "route".into(),
        ..Route::default()
    };
    compile(&chain(), &mut Ports(15000), &settings, &start, &route).unwrap()
}

#[test]
fn local_answers_precede_fake_ip_and_bootstrap_stays_independent() {
    let plan = advanced_dns_plan().sing;
    assert_eq!(plan["dns"]["final"], "dns-direct");
    assert_eq!(plan["dns"]["independent_cache"], true);
    assert!(plan["dns"].get("strategy").is_none());
    assert_eq!(plan["dns"]["rules"][0]["domain"][0], "first.example");
    assert_eq!(plan["dns"]["rules"][1]["answer"], "*. 60 IN A 127.0.0.1");
    assert_eq!(plan["dns"]["rules"][2]["answer"], "*. 60 IN AAAA ::1");
    assert_eq!(plan["dns"]["rules"][3]["server"], "fake");
    assert_eq!(plan["ntp"]["write_to_system"], false);
    assert_eq!(plan["certificate"]["store"], "mozilla");
}

#[test]
fn direct_dns_route_rules_precede_fake_ip_catch_all() {
    let mut settings = Settings::default();
    settings.dns.fake_ip = true;
    settings.dns.route_rules = true;
    let route = Route {
        name: "Split".into(),
        rules: vec![
            Rule {
                domain_suffix: vec!["direct.example".into()],
                outbound: Some(Target::DIRECT),
                ..Default::default()
            },
            Rule {
                domain_suffix: vec!["proxy.example".into()],
                outbound: Some(Target::PROXY),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let built = compile(
        &chain(),
        &mut Ports(15000),
        &settings,
        &Start {
            profile_id: 1,
            ..Default::default()
        },
        &route,
    )
    .unwrap();
    let rules = built.sing["dns"]["rules"].as_array().unwrap();
    let direct_pos = rules
        .iter()
        .position(|r| r["domain_suffix"][0] == "direct.example")
        .unwrap();
    let fake_pos = rules.iter().position(|r| r["server"] == "fake").unwrap();
    assert!(direct_pos < fake_pos);
    assert_eq!(built.sing["dns"]["independent_cache"], true);
}

#[test]
#[ignore = "runs offline check only on both configured sing-box versions"]
fn external_dns_validation() {
    let plan = advanced_dns_plan();
    for env in ["THRONE_TEST_ENGINES", "THRONE_TEST_FORK"] {
        check_in(env, "sing-box", &["check", "-c", "stdin"], &plan.sing);
    }
}

#[test]
fn tun_only_has_no_public_proxy_listener() {
    let db = chain();
    let settings = Settings {
        mixed_enabled: false,
        ..Settings::default()
    };
    let mut start = Start {
        profile_id: 1,
        tun: true,
        ..Start::default()
    };
    let route = Route {
        name: "route".into(),
        ..Route::default()
    };
    let built = compile(&db, &mut Ports(15000), &settings, &start, &route).unwrap();
    assert_eq!(built.mixed_port, None);
    assert_eq!(built.sing["inbounds"].as_array().unwrap().len(), 1);
    assert_eq!(built.sing["inbounds"][0]["type"], "tun");
    start.system_proxy = true;
    assert!(matches!(
        compile(&db, &mut Ports(15000), &settings, &start, &route),
        Err(Error::InvalidConfig)
    ));
    start.tun = false;
    start.system_proxy = false;
    assert!(matches!(
        compile(&db, &mut Ports(15000), &settings, &start, &route),
        Err(Error::InvalidConfig)
    ));
}

#[test]
fn mixed_chain_links_in_display_order_and_authenticates_both_bridges() {
    let built = plan(&chain(), 4);
    assert_eq!(built.xray.len(), 1);
    assert_eq!(built.sing["outbounds"][1]["server"], "third.example");
    assert_eq!(built.sing["outbounds"][1]["detour"], "proxy-hop-1");
    assert_eq!(
        built.sing["outbounds"][2]["password"],
        built.xray[0]["inbounds"][0]["settings"]["accounts"][0]["pass"]
    );
    assert_eq!(
        built.sing["inbounds"][1]["users"][0]["password"],
        built.xray[0]["outbounds"][1]["settings"]["servers"][0]["users"][0]["pass"]
    );
    assert_ne!(
        built.sing["inbounds"][1]["users"][0]["password"],
        built.sing["outbounds"][2]["password"]
    );
    assert_eq!(built.sing["route"]["rules"][0]["outbound"], "proxy-hop-2");
    assert_eq!(
        built.sing["dns"]["rules"][0]["domain"],
        json!(["first.example", "second.example", "third.example"])
    );
}

#[test]
fn xray_pool_shares_one_process_with_distinct_credentials_and_routes() {
    let mut db = TestStore::default();
    for id in 1..=32 {
        db.insert(id,json!({"tag":format!("node-{id}"),"protocol":"socks","settings":{"servers":[{"address":"node.example","port":1000+id}]}}));
    }
    db.insert(
        33,
        json!({"type":"autoselector","gid":0,"build_limit":32,"exclude_unavailable":false}),
    );
    let built = plan(&db, 33);
    assert_eq!(built.xray.len(), 1);
    let x = &built.xray[0];
    let mut passwords = std::collections::HashSet::new();
    let mut ports = std::collections::HashSet::new();
    for i in 0..32 {
        let input = &x["inbounds"][i];
        let rule = &x["routing"]["rules"][i];
        let output = &x["outbounds"][i];
        assert!(passwords.insert(input["settings"]["accounts"][0]["pass"].as_str().unwrap()));
        assert!(ports.insert(input["port"].as_u64().unwrap()));
        assert_eq!(rule["inboundTag"][0], input["tag"]);
        assert_eq!(rule["outboundTag"], output["tag"]);
        assert_eq!(built.sing["outbounds"][i + 1]["server_port"], input["port"]);
    }
}

#[test]
fn selectors_filter_rank_and_pin() {
    let mut db = chain();
    db.insert(5,json!({"type":"autoselector","gid":0,"name_filter":"first|third","build_limit":2,"pinned_id":1}));
    let built = plan(&db, 5);
    let selector = built.sing["outbounds"].as_array().unwrap().last().unwrap();
    assert_eq!(selector["default"], "member-1");
    assert_eq!(
        selector["outbounds"],
        json!(["automatic", "member-1", "member-3"])
    );
    assert!(built.xray.is_empty());
}

#[test]
fn cross_group_autoselector_uses_target_group_front_and_landing_proxies() {
    struct MultiGroup {
        groups: BTreeMap<Id, Group>,
        profiles: BTreeMap<Id, (Id, Profile)>,
    }
    impl Catalog for MultiGroup {
        fn profile(&self, id: Id) -> Result<(Id, Profile)> {
            self.profiles.get(&id).cloned().ok_or(Error::NotFound)
        }
        fn group(&self, id: Id) -> Result<Group> {
            self.groups.get(&id).cloned().ok_or(Error::NotFound)
        }
        fn members(&self, gid: Id) -> Result<Vec<ProfileInfo>> {
            Ok(self
                .profiles
                .iter()
                .filter(|(_, (g, _))| *g == gid)
                .map(|(&id, (_, p))| ProfileInfo {
                    id,
                    group_id: gid,
                    name: p.name.clone(),
                    kind: p.kind,
                    server: None,
                    port: None,
                    latency_ms: None,
                    latency_at: 0,
                    upload: 0,
                    download: 0,
                    country: None,
                    exit_ip: None,
                    download_bps: None,
                    upload_bps: None,
                })
                .collect())
        }
    }

    let mut db = MultiGroup {
        groups: BTreeMap::from([
            (
                1,
                Group {
                    name: "HostGroup".into(),
                    ..Group::default()
                },
            ),
            (
                2,
                Group {
                    name: "TargetGroup".into(),
                    front: Some(10),
                    ..Group::default()
                },
            ),
        ]),
        profiles: BTreeMap::new(),
    };
    db.profiles.insert(
        10,
        (
            2,
            from_value(
                json!({"type":"socks","tag":"Front","server":"front.example","server_port":1080}),
            )
            .unwrap(),
        ),
    );
    db.profiles.insert(
        11,
        (
            2,
            from_value(
                json!({"type":"socks","tag":"Exit","server":"exit.example","server_port":1080}),
            )
            .unwrap(),
        ),
    );
    // AutoSelector lives in group 1 (no front/landing), targets group 2 (front = 10).
    db.profiles.insert(
        20,
        (
            1,
            from_value(json!({"type":"autoselector","gid":2})).unwrap(),
        ),
    );

    let plan_preview = selector_plan(&db, 20).unwrap();
    assert_eq!(plan_preview.built, vec![11]);
    assert!(plan_preview.rejected.contains(&RejectedMember {
        id: 10,
        reason: SkipReason::ChainMember,
    }));

    let built = compile(
        &db,
        &mut Ports(15000),
        &Settings::default(),
        &Start {
            profile_id: 20,
            ..Start::default()
        },
        &Route {
            name: "Default".into(),
            ..Route::default()
        },
    )
    .unwrap();
    let outbounds = built.sing["outbounds"].as_array().unwrap();
    let member = outbounds.iter().find(|o| o["tag"] == "member-11").unwrap();
    assert_eq!(member["detour"], "member-11-hop-1");
    let front = outbounds
        .iter()
        .find(|o| o["tag"] == "member-11-hop-1")
        .unwrap();
    assert_eq!(front["server"], "front.example");
}

#[test]
fn no_untrusted_process_or_path_fields() {
    let mut base = json!({"type":"socks","server":"site.example","server_port":1000});
    for key in [
        "extra_core_path",
        "command",
        "detour",
        "bind_interface",
        "private_key_path",
        "path",
        "log",
        "inbounds",
    ] {
        base[key] = json!("C:/example");
        assert!(from_value(base.clone()).is_err(), "{key}");
        base.as_object_mut().unwrap().remove(key);
    }
    for v in [
        json!({"type":"http","server":"example.org","server_port":80,"tls":{"insecure":true}}),
        json!({"type":"ssh","server":"example.org","server_port":22,"user":"u","private_key_path":"x"}),
        json!({"type":"shadowsocks","server":"host","server_port":4,"plugin":"exec","method":"aes-128-gcm","password":"test"}),
        json!({"type":"http","server":"example.org","server_port":443,"headers":{"Host":"x\r\nbad"}}),
        json!({"type":"chain","list":[1,1]}),
        json!({"type":"autoselector","gid":1,"name_filter":"(a)\\1"}),
        json!({"type":"custom","subtype":"fullconfig","config":"{\"log\":{\"output\":\"file\"},\"outbounds\":[{\"tag\":\"x\",\"type\":\"direct\"}]}"}),
        json!({"protocol":"socks","settings":{"address":"localhost","port":0}}),
    ] {
        assert!(from_value(v.clone()).is_err(), "{v}");
    }
}

#[test]
fn system_dns_requires_an_independent_resolver() {
    let db = chain();
    let start = Start {
        profile_id: 1,
        system_dns: true,
        ..Start::default()
    };
    let mut s = Settings::default();
    let route = Route {
        name: "System".into(),
        ..Route::default()
    };
    let build = |s: &Settings| compile(&db, &mut Ports(12000), s, &start, &route);
    assert!(matches!(build(&s), Err(Error::InvalidConfig)));
    s.dns.listen_port = Some(53);
    assert!(matches!(build(&s), Err(Error::InvalidConfig)));
    s.dns.direct = "tls://1.1.1.1".into();
    assert!(build(&s).is_ok());
    s.dns.direct = "https://localhost:443/path".into();
    assert!(build(&s).is_err());
}

#[test]
fn namespaced_full_document_and_legacy_wrapper() {
    let mut db = chain();
    let v = json!({"outbounds":[{"tag":"direct","type":"direct"},{"type":"selector","tag":"proxy","outbounds":["direct"]}],
        "route":{"final":"proxy"}});
    db.insert(
        5,
        json!({"type":"custom","name":"Full","subtype":"fullconfig","config":v.to_string()}),
    );
    let built = plan(&db, 5);
    assert_eq!(
        built.sing["outbounds"][2]["outbounds"][0],
        "proxy-internal-0"
    );
}

fn check_engine(binary: &str, cmd: &[&str], v: &Value) {
    check_in("THRONE_TEST_ENGINES", binary, cmd, v);
}
fn check_in(variable: &str, binary: &str, cmd: &[&str], v: &Value) {
    let root = std::env::var_os(variable).expect("provide an absolute test engine directory");
    let path =
        std::path::Path::new(&root).join(format!("{binary}{}", std::env::consts::EXE_SUFFIX));
    assert!(path.is_absolute());
    let mut child = Command::new(path)
        .args(cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(v.to_string().as_bytes())
        .unwrap();
    assert!(
        child.wait().unwrap().success(),
        "configuration rejected by {binary}"
    );
}

#[test]
#[ignore = "requires THRONE_TEST_FORK"]
fn fork_tls_defaults_yield_to_local_flags_and_preserve_the_stored_profile() {
    let mut db = TestStore::default();
    db.insert(
        1,
        json!({"type":"trojan","server":"test.example","server_port":443,
        "password":"fixture","tcp_fast_open":true,"tls":{"enabled":true}}),
    );
    db.insert(
        2,
        json!({"type":"trojan","server":"test.example","server_port":443,
        "password":"fixture","tcp_fast_open":true,
        "tls":{"enabled":true,"fragment":false,"tls_tricks":{"mixedcase_sni":false},
            "utls":{"enabled":true,"fingerprint":"firefox"}}}),
    );
    let mut s = Settings {
        tls: TlsDefaults {
            fragment: true,
            mixedcase_sni: true,
            fingerprint: Some("chrome".into()),
            custom_fragment: Some(CustomFragment {
                size_bytes: [10, 100],
                sleep_ms: [2, 5],
            }),
        },
        ..Default::default()
    };
    let build = |id, s: &Settings| {
        compile(
            &db,
            &mut Ports(17000),
            s,
            &Start {
                profile_id: id,
                ..Default::default()
            },
            &Route {
                name: "Default".into(),
                ..Default::default()
            },
        )
    };
    for id in [1, 2] {
        let config = build(id, &s).unwrap().sing;
        let node = &config["outbounds"][1];
        assert!(node["tls"].get("fragment").is_none());
        if id == 1 {
            assert_eq!(node["tls_fragment"]["size"], "10-100");
            assert_eq!(node["tls"]["tls_tricks"]["mixedcase_sni"], true);
            assert_eq!(node["tls"]["utls"]["fingerprint"], "chrome");
            assert!(node.get("tcp_fast_open").is_none());
            assert_eq!(db.profiles[&id].settings["tcp_fast_open"], true);
        } else {
            assert!(node.get("tls_fragment").is_none());
            assert!(node["tls"].get("tls_tricks").is_none());
            assert_eq!(node["tls"]["utls"]["fingerprint"], "firefox");
            assert_eq!(node["tcp_fast_open"], true);
        }
        check_in(
            "THRONE_TEST_FORK",
            "sing-box",
            &["check", "-c", "stdin"],
            &config,
        );
    }
    s.tls.custom_fragment.as_mut().unwrap().size_bytes = [100, 10];
    assert!(matches!(build(1, &s), Err(Error::InvalidConfig)));
}

#[test]
#[ignore = "requires THRONE_TEST_ENGINES and THRONE_TEST_FORK"]
fn warp_wraps_the_selected_outbound_and_bypass_never_becomes_direct() {
    let mut db = chain();
    db.insert(
        5,
        json!({
            "type":"wireguard","address":["172.16.0.2/32","fd00::2/128"],
            "private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mtu":1280,
            "peers":[{"address":"192.0.2.1","port":2408,"reserved":[1,2,3],
                "public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "allowed_ips":["0.0.0.0/0","::/0"],"persistent_keepalive_interval":10}]
        }),
    );
    for warp in [None, Some(5)] {
        let built = compile(
            &db,
            &mut Ports(15000),
            &Settings {
                warp,
                ..Default::default()
            },
            &Start {
                profile_id: 1,
                ..Default::default()
            },
            &Route {
                name: "Test".into(),
                default_outbound: Target::WARP,
                rules: vec![Rule {
                    domain: vec!["test.example".into()],
                    outbound: Some(Target::WARP),
                    ..Default::default()
                }],
                ..Default::default()
            },
        )
        .unwrap();
        let tag = if warp.is_some() {
            "warp-bypass"
        } else {
            "proxy"
        };
        assert_eq!(built.sing["outbounds"][1]["tag"], tag);
        assert_eq!(built.sing["route"]["final"], tag);
        let rules = built.sing["route"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|r| r["outbound"] == tag && r["domain"][0] == "test.example")
        );
        if warp.is_some() {
            assert_eq!(built.sing["endpoints"][0]["detour"], tag);
            assert_eq!(built.sing["endpoints"][0]["tag"], "proxy");
        }
        for variable in ["THRONE_TEST_FORK", "THRONE_TEST_ENGINES"] {
            check_in(variable, "sing-box", &["check", "-c", "stdin"], &built.sing);
        }
    }
}

#[test]
#[ignore = "requires THRONE_TEST_ENGINES with sing-box and Xray"]
fn external_validation() {
    let mut db = chain();
    db.insert(5, json!({"type":"autoselector","gid":0}));
    db.insert(6, json!({"protocol":"freedom"}));
    db.insert(7, json!({"type":"chain","list":[1,2,6]}));
    for id in 1..=7 {
        let built = plan(&db, id);
        check_engine("sing-box", &["check", "-c", "stdin"], &built.sing);
        for x in built.xray {
            check_engine(
                "xray",
                &["run", "-test", "-format", "json", "-c", "stdin:"],
                &x,
            );
        }
    }
}
