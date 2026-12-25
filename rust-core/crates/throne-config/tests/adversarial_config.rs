use ipnet::IpNet;
use serde_json::{Value, json};
use std::{collections::HashMap, time::Instant};
use throne_config::{Catalog, PortAllocator, compile, from_value, normalize, validate_group};
use throne_model::*;
use throne_routing as routing;

struct FakeCatalog {
    groups: HashMap<Id, Group>,
    profiles: HashMap<Id, (Id, Profile)>,
}

impl Catalog for FakeCatalog {
    fn profile(&self, id: Id) -> Result<(Id, Profile)> {
        self.profiles.get(&id).cloned().ok_or(Error::NotFound)
    }
    fn group(&self, id: Id) -> Result<Group> {
        self.groups.get(&id).cloned().ok_or(Error::NotFound)
    }
    fn members(&self, group: Id) -> Result<Vec<ProfileInfo>> {
        Ok(self
            .profiles
            .iter()
            .filter(|(_, (gid, _))| *gid == group)
            .map(|(&id, (gid, p))| ProfileInfo {
                id,
                group_id: *gid,
                kind: p.kind,
                name: p.name.clone(),
                server: None,
                port: None,
                latency_ms: None,
                latency_at: 0,
                country: None,
                exit_ip: None,
                upload: 0,
                download: 0,
                download_bps: None,
                upload_bps: None,
            })
            .collect())
    }
}

struct FakePorts(u16);
impl PortAllocator for FakePorts {
    fn reserve(&mut self, preferred: u16) -> Result<u16> {
        if preferred != 0 {
            return Ok(preferred);
        }
        self.0 += 1;
        Ok(self.0)
    }
    fn secret(&self) -> Result<Secret> {
        Ok(Secret("0123456789abcdef0123456789abcdef".into()))
    }
}

fn socks(tag: &str, host: &str) -> Profile {
    from_value(json!({
        "type": "socks",
        "tag": tag,
        "server": host,
        "server_port": 1080
    }))
    .unwrap()
}

#[test]
fn redos_regex_patterns_stay_linear_and_bounded() {
    let patterns = [
        "(a+)+$",
        "([a-zA-Z]+)*$",
        "(a|aa)+$",
        "(a|a?)+$",
        "((a+)+)+b",
        "^(a+)+\\.(b+)+\\.example$",
    ];
    let hostile_domain = format!("{}.example", "a".repeat(200));

    for pat in patterns {
        let mut route = Route {
            name: "ReDoS".into(),
            rules: vec![Rule {
                action: Action::Route,
                outbound: Some(Target::DIRECT),
                domain_regex: vec![pat.into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let started = Instant::now();
        if routing::normalize(&mut route).is_ok() {
            let probe = Probe {
                domain: Some(hostile_domain.clone()),
                ..Default::default()
            };
            let _ = routing::explain(&route, &probe);
        }
        assert!(
            started.elapsed().as_millis() < 250,
            "regex pattern {pat} caused non-linear delay: {:?}",
            started.elapsed()
        );
    }

    // Excessive regex length (> 512), deep nesting (> 32), and giant repetition bounds rejected.
    assert!(routing::regex(&"a".repeat(513)).is_err());
    let deep_parens = format!("{}a{}", "(".repeat(40), ")".repeat(40));
    assert!(routing::regex(&deep_parens).is_err());
    assert!(routing::regex("a{1000000}").is_err());
}

#[test]
fn giant_cidr_lists_and_route_budgets_are_enforced() {
    // 1. Exceeding MAX_ITEMS (32_768) CIDRs in one rule -> LimitExceeded.
    let mut huge_cidrs = Vec::with_capacity(32_770);
    for i in 0u32..32_770 {
        let a = ((i >> 8) & 0xff) as u8;
        let b = (i & 0xff) as u8;
        huge_cidrs.push(format!("10.{a}.{b}.0/24").parse::<IpNet>().unwrap());
    }
    let mut route = Route {
        name: "GiantCidr".into(),
        rules: vec![Rule {
            action: Action::Route,
            outbound: Some(Target::DIRECT),
            ip_cidr: huge_cidrs,
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(routing::normalize(&mut route), Err(Error::LimitExceeded));

    // 2. Exceeding MAX_RULES (4096) -> InvalidRoute or LimitExceeded.
    let mut too_many_rules = Route {
        name: "ManyRules".into(),
        rules: (0..MAX_RULES + 1)
            .map(|_| Rule {
                action: Action::Route,
                outbound: Some(Target::DIRECT),
                domain: vec!["example.org".into()],
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    assert!(routing::normalize(&mut too_many_rules).is_err());

    // 3. Exceeding MAX_PATTERNS (128 regexes) -> LimitExceeded.
    let mut too_many_regex = Route {
        name: "ManyRegex".into(),
        rules: vec![Rule {
            action: Action::Route,
            outbound: Some(Target::DIRECT),
            domain_regex: (0..129).map(|i| format!("^host{i}\\.example$")).collect(),
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(
        routing::normalize(&mut too_many_regex),
        Err(Error::LimitExceeded)
    );

    // 4. Deeply nested logical rules (> depth 8) -> LimitExceeded.
    let mut leaf = Rule {
        domain: vec!["example.org".into()],
        ..Default::default()
    };
    for _ in 0..10 {
        leaf = Rule {
            kind: "logical".into(),
            mode: Some(Logic::And),
            rules: vec![leaf],
            ..Default::default()
        };
    }
    leaf.action = Action::Route;
    leaf.outbound = Some(Target::DIRECT);
    let mut deep_route = Route {
        name: "DeepLogical".into(),
        rules: vec![leaf],
        ..Default::default()
    };
    assert_eq!(
        routing::normalize(&mut deep_route),
        Err(Error::LimitExceeded)
    );
}

#[test]
fn cyclic_proxy_chains_and_nested_chains_are_rejected() {
    let mut catalog = FakeCatalog {
        groups: HashMap::from([(
            1,
            Group {
                name: "Default".into(),
                ..Group::default()
            },
        )]),
        profiles: HashMap::new(),
    };
    catalog
        .profiles
        .insert(1, (1, socks("leaf", "93.184.216.34")));
    // Self-loop chain: 2 -> [2]
    catalog.profiles.insert(
        2,
        (1, from_value(json!({"type":"chain","list":[2]})).unwrap()),
    );
    // Mutual cycle: 3 -> [4], 4 -> [3]
    catalog.profiles.insert(
        3,
        (1, from_value(json!({"type":"chain","list":[4]})).unwrap()),
    );
    catalog.profiles.insert(
        4,
        (1, from_value(json!({"type":"chain","list":[3]})).unwrap()),
    );
    // Chain containing another chain: 5 -> [1, 3]
    catalog.profiles.insert(
        5,
        (
            1,
            from_value(json!({"type":"chain","list":[1, 3]})).unwrap(),
        ),
    );
    // Chain containing autoselector: 6 -> autoselector, 7 -> [1, 6]
    catalog.profiles.insert(
        6,
        (
            1,
            from_value(json!({"type":"autoselector","gid":1})).unwrap(),
        ),
    );
    catalog.profiles.insert(
        7,
        (
            1,
            from_value(json!({"type":"chain","list":[1, 6]})).unwrap(),
        ),
    );

    let settings = Settings::default();
    let route = Route {
        name: "Default".into(),
        ..Default::default()
    };
    for bad_id in [2, 3, 4, 5, 7] {
        let mut ports = FakePorts(30000);
        let start = Start {
            profile_id: bad_id,
            ..Default::default()
        };
        assert!(
            compile(&catalog, &mut ports, &settings, &start, &route).is_err(),
            "cyclic/nested chain profile {bad_id} must be rejected"
        );
    }

    // Group front/landing loop: front == landing is rejected by validate_group.
    let bad_group = Group {
        name: "Loop".into(),
        front: Some(1),
        landing: Some(1),
        ..Default::default()
    };
    assert!(validate_group(&bad_group).is_err());

    // Group front referencing a chain is rejected at compile time.
    catalog.groups.insert(
        2,
        Group {
            name: "BadFront".into(),
            front: Some(3),
            ..Default::default()
        },
    );
    catalog
        .profiles
        .insert(8, (2, socks("member", "93.184.216.34")));
    let mut ports = FakePorts(31000);
    assert!(
        compile(
            &catalog,
            &mut ports,
            &settings,
            &Start {
                profile_id: 8,
                ..Default::default()
            },
            &route
        )
        .is_err()
    );
}

#[test]
fn config_injection_control_chars_and_reserved_outbound_tags() {
    // 1. Control chars / newlines / NUL / dangerous options rejected in sing-box & Xray profiles.
    let hostile_profiles = [
        json!({"type":"socks","tag":"ok\n--evil","server":"93.184.216.34","server_port":1080}),
        json!({"type":"socks","tag":"ok\r\n","server":"93.184.216.34","server_port":1080}),
        json!({"type":"socks","tag":"ok\0","server":"93.184.216.34","server_port":1080}),
        json!({"type":"socks","tag":"ok","server":"93.184.216.34\n127.0.0.1","server_port":1080}),
        json!({"type":"trojan","tag":"tls","server":"93.184.216.34","server_port":443,"password":"p","tls":{"enabled":true,"insecure":true}}),
        json!({"type":"trojan","tag":"tls","server":"93.184.216.34","server_port":443,"password":"p","tls":{"enabled":true,"certificate_path":"/etc/passwd"}}),
        json!({"type":"trojan","tag":"hdr","server":"93.184.216.34","server_port":443,"password":"p","transport":{"type":"ws","path":"/ws","headers":{"Transfer-Encoding":"chunked"}}}),
        json!({"type":"trojan","tag":"hdr","server":"93.184.216.34","server_port":443,"password":"p","transport":{"type":"ws","path":"/ws","headers":{"Host":"a","host":"b"}}}),
        json!({"type":"trojan","tag":"hdr","server":"93.184.216.34","server_port":443,"password":"p","transport":{"type":"ws","path":"/ws","headers":{"X-Evil":"val\r\nInjected: 1"}}}),
        json!({"protocol":"vless","settings":{"vnext":[{"address":"93.184.216.34","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}]}]},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"allowInsecure":true}}}),
        json!({"protocol":"vless","settings":{"vnext":[{"address":"93.184.216.34","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}]}]},"streamSettings":{"network":"xhttp","xhttpSettings":{"downloadSettings":{"address":"127.0.0.1"}}}}),
    ];
    for val in hostile_profiles {
        let res = from_value(val.clone()).and_then(|mut p| {
            normalize(&mut p)?;
            Ok(p)
        });
        assert!(res.is_err(), "hostile profile must be rejected: {val}");
    }

    // 2. Attempting to overwrite reserved outbound tags ("direct", "block", "dns-out", "proxy").
    for reserved in ["direct", "block", "dns-out", "proxy", "warp", "warp-bypass"] {
        let mut catalog = FakeCatalog {
            groups: HashMap::from([(
                1,
                Group {
                    name: "Default".into(),
                    ..Group::default()
                },
            )]),
            profiles: HashMap::from([(1, (1, socks(reserved, "93.184.216.34")))]),
        };
        let mut ports = FakePorts(32000);
        let plan = compile(
            &catalog,
            &mut ports,
            &Settings::default(),
            &Start {
                profile_id: 1,
                ..Default::default()
            },
            &Route {
                name: "Default".into(),
                ..Default::default()
            },
        )
        .unwrap();

        let outbounds = plan.sing["outbounds"].as_array().unwrap();
        // Verify "direct" outbound is ALWAYS a real `type == "direct"` outbound, never overwritten by user socks!
        let direct_obs: Vec<&Value> = outbounds
            .iter()
            .filter(|o| o["tag"].as_str() == Some("direct"))
            .collect();
        assert_eq!(direct_obs.len(), 1);
        assert_eq!(direct_obs[0]["type"].as_str(), Some("direct"));

        // Verify no duplicate outbound tags exist and user socks profile got isolated tag "proxy".
        let mut seen = std::collections::HashSet::new();
        for ob in outbounds {
            let tag = ob["tag"].as_str().unwrap();
            assert!(
                seen.insert(tag),
                "duplicate outbound tag {tag} when user profile named {reserved}"
            );
            if ob["type"].as_str() == Some("socks") {
                assert_eq!(tag, "proxy");
            }
        }
        // Also ensure "block" and "dns-out" cannot be hijacked as a user socks outbound.
        for ob in outbounds {
            if matches!(ob["tag"].as_str(), Some("block" | "dns-out")) {
                assert_ne!(ob["type"].as_str(), Some("socks"));
            }
        }
        catalog.profiles.clear();
    }
}

#[test]
fn hostile_dns_answers_regex_and_rule_budget() {
    // 1. Overly long, deeply nested, and invalid regex selectors in dns.answers must be rejected.
    let bad_selectors = [
        format!("regex:{}", "a".repeat(513)),
        format!("regex:{}a{}", "(".repeat(40), ")".repeat(40)),
        "regex:a{1000000}".into(),
        "regex:[unclosed".into(),
        "regex:(?P<bad".into(),
    ];
    for sel in bad_selectors {
        let mut settings = Settings::default();
        settings.dns.answers = vec![DnsAnswer {
            selectors: vec![sel.clone()],
            ipv4: Some("198.51.100.10".parse().unwrap()),
            ipv6: None,
        }];
        assert!(
            throne_config::validate_settings(&settings).is_err(),
            "dns.answers must reject hostile regex selector: {sel}"
        );
    }

    // 2. Classic ReDoS regex inside dns.answers must validate swiftly and stay linear.
    let started = Instant::now();
    let mut settings = Settings::default();
    settings.dns.answers = vec![DnsAnswer {
        selectors: vec!["regex:(a+)+$".into()],
        ipv4: Some("198.51.100.10".parse().unwrap()),
        ipv6: None,
    }];
    let _ = throne_config::validate_settings(&settings);
    assert!(
        started.elapsed().as_millis() < 250,
        "dns.answers ReDoS check took too long: {:?}",
        started.elapsed()
    );

    // 3. Total regex budget across dns.answers (> 128 patterns) must fail with LimitExceeded.
    let mut many_settings = Settings::default();
    many_settings.dns.answers = vec![DnsAnswer {
        selectors: (0..129)
            .map(|i| format!("regex:^h{i}\\.example$"))
            .collect(),
        ipv4: Some("198.51.100.10".parse().unwrap()),
        ipv6: None,
    }];
    assert_eq!(
        throne_config::validate_settings(&many_settings),
        Err(Error::LimitExceeded)
    );
}
