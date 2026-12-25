use serde_json::json;
use throne_config::normalize;
use throne_model::*;
use throne_subscription::{parse, parse_link, parse_remote};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next() as usize) % max
        }
    }
}

fn contains_insecure_flag(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Object(m) => m.iter().any(|(k, val)| {
            (matches!(
                k.as_str(),
                "insecure"
                    | "allowInsecure"
                    | "skip-cert-verify"
                    | "certificate_path"
                    | "private_key_path"
            ) && val != &serde_json::Value::Bool(false))
                || contains_insecure_flag(val)
        }),
        serde_json::Value::Array(a) => a.iter().any(contains_insecure_flag),
        _ => false,
    }
}

#[test]
fn deterministic_share_link_mutation_fuzz_never_panics() {
    let vmess_payload = standard64(
        br#"{"v":"2","ps":"vm","add":"93.184.216.34","port":"443","id":"11111111-1111-4111-8111-111111111111","aid":"0","net":"ws","type":"none","host":"cdn.example.org","path":"/ws","tls":"tls"}"#,
    );
    let ss_user = encode64(b"aes-256-gcm:secret-pass");
    let seeds = vec![
        "vless://11111111-1111-4111-8111-111111111111@93.184.216.34:443?security=tls&sni=example.org#vless".to_string(),
        format!("vmess://{vmess_payload}"),
        "trojan://pass123@93.184.216.34:443?sni=example.org#tr".to_string(),
        format!("ss://{ss_user}@93.184.216.34:8388#ss"),
        "hy2://pass123@93.184.216.34:443?sni=example.org#hy2".to_string(),
        "tuic://11111111-1111-4111-8111-111111111111:secret@93.184.216.34:443?sni=example.org#tuic".to_string(),
        "wg://93.184.216.34:51820?publicKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=&privateKey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=&address=10.0.0.2/32#wg".to_string(),
        "ssh://user:pass@93.184.216.34:22#ssh".to_string(),
        "socks://user:pass@93.184.216.34:1080#socks".to_string(),
        "http://user:pass@93.184.216.34:8080#http".to_string(),
        "anytls://secret@93.184.216.34:443?sni=example.org#any".to_string(),
        "mieru://user:pass@93.184.216.34:8443?port=8443&protocol=TCP#mieru".to_string(),
    ];

    let hostile_tokens = [
        "\0",
        "\r\n",
        "\x1b[31m",
        "\u{202e}",
        "\u{200b}",
        "\u{feff}",
        "%ZZ",
        "%00",
        "%2",
        ":0",
        ":65536",
        ":99999999999",
        ":-1",
        "@127.0.0.1:",
        "@169.254.169.254:",
        "@[::ffff:127.0.0.1]:",
        "&allowInsecure=1",
        "&insecure=1",
        "&skip-cert-verify=true",
        "&sni=foo.onion",
        &format!("&pad={}", "A".repeat(16_384)),
        &"(".repeat(64),
    ];

    let mut rng = Rng(0x5eed_cafe_1234_5678);
    let mut mutated_cases = 0usize;

    for (idx, seed) in seeds.iter().enumerate() {
        for round in 0..55 {
            mutated_cases += 1;
            let mut s = seed.clone();
            match round % 7 {
                0 => {
                    // Truncate at a random char boundary.
                    let chars: Vec<char> = s.chars().collect();
                    let cut = rng.range(chars.len() + 1);
                    s = chars[..cut].iter().collect();
                }
                1 => {
                    // Insert a hostile token at a random char boundary.
                    let tok = hostile_tokens[rng.range(hostile_tokens.len())];
                    let chars: Vec<char> = s.chars().collect();
                    let pos = rng.range(chars.len() + 1);
                    let mut out: String = chars[..pos].iter().collect();
                    out.push_str(tok);
                    out.extend(&chars[pos..]);
                    s = out;
                }
                2 => {
                    // Mutate raw bytes and lossily decode or wrap as base64.
                    let mut bytes = s.into_bytes();
                    if !bytes.is_empty() {
                        for _ in 0..4 {
                            let i = rng.range(bytes.len());
                            bytes[i] ^= (rng.next() as u8) | 1;
                        }
                    }
                    s = if round % 2 == 0 {
                        String::from_utf8_lossy(&bytes).into_owned()
                    } else {
                        format!("vmess://{}", standard64(&bytes))
                    };
                }
                3 => {
                    // Append duplicate and huge query parameters.
                    s.push_str("?a=1&a=2&b=");
                    s.push_str(&"x".repeat((round * 73) % 8192 + 1));
                }
                4 => {
                    // Corrupt scheme/authority delimiters.
                    s = s.replacen("://", "://\0@/", 1);
                }
                5 => {
                    // Wrap mutated seed in base64 subscription body.
                    let raw = format!("{s}\n{}", hostile_tokens[idx % hostile_tokens.len()]);
                    s = standard64(raw.as_bytes());
                }
                _ => {
                    // Control characters + huge fragment.
                    s.push('#');
                    s.push(char::from((round % 32) as u8));
                    s.push_str(&"z".repeat(4096));
                }
            }

            let _ = parse_link(&s);
            let _ = parse(&s);
            if let Ok(profiles) = parse_remote(&s) {
                for mut p in profiles {
                    assert!(
                        !contains_insecure_flag(&p.settings),
                        "unsafe flag survived parse_remote for seed {idx} round {round}"
                    );
                    normalize(&mut p).expect("accepted remote profile must normalize cleanly");
                }
            }
        }
    }
    assert!(mutated_cases >= 600);

    // Explicitly hostile non-UTF8 base64 payloads must fail cleanly without panic.
    let bad_utf8_b64 = standard64(&[0xff, 0xfe, 0x00, 0xc3, 0x28, 0x80]);
    assert!(parse(&bad_utf8_b64).is_err());
    assert!(parse_link(&format!("vmess://{bad_utf8_b64}")).is_err());
    assert!(parse_link(&format!("ss://{bad_utf8_b64}@93.184.216.34:8388#x")).is_err());
}

#[test]
fn ssrf_and_special_host_bypass_matrix() {
    let hostile_hosts = [
        // IPv4 octal / hex / integer / shorthand / private / loopback / IMDS / CGNAT
        "127.0.0.1",
        "127.1",
        "0177.0.0.1",
        "0x7f000001",
        "2130706433",
        "0.0.0.0",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "100.127.255.254",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "198.18.0.1",
        "224.0.0.1",
        "255.255.255.255",
        // IPv6 loopback / IPv4-mapped / ULA / link-local / 6to4 / doc / unspecified
        "[::1]",
        "[::]",
        "[::ffff:127.0.0.1]",
        "[::ffff:169.254.169.254]",
        "[::ffff:10.0.0.1]",
        "[::ffff:7f00:1]",
        "[fc00::1]",
        "[fd12:3456::1]",
        "[fe80::1]",
        "[2002:7f00:1::1]",
        "[2001:db8::1]",
        "[2001::1]",
        // Special / local / onion / trailing dot / mixed case / single-label / punycode
        "localhost",
        "LOCALHOST",
        "localhost.",
        "LoCaLhOsT.",
        "sub.localhost",
        "sub.localhost.",
        "printer.local",
        "PRINTER.LOCAL.",
        "service.internal",
        "router.home.arpa",
        "hidden.onion",
        "HIDDEN.ONION.",
        "intranet",
        "xn--bcher-kva.localhost",
        "xn--bcher-kva.local.",
        "xn--bcher-kva.onion",
    ];

    for h in hostile_hosts {
        let https = format!("https://{h}/sub");
        assert!(
            remote_url(&https).is_err(),
            "remote_url must reject SSRF host: {h}"
        );

        let vless = format!(
            "vless://11111111-1111-4111-8111-111111111111@{h}:443?security=tls&sni=example.org#t"
        );
        assert!(
            parse_remote(&vless).is_err(),
            "parse_remote(vless) must reject SSRF host: {h}"
        );

        let trojan = format!("trojan://secret@{h}:443?sni=example.org#t");
        assert!(
            parse_remote(&trojan).is_err(),
            "parse_remote(trojan) must reject SSRF host: {h}"
        );

        let socks = format!("socks://user:pass@{h}:1080#s");
        assert!(
            parse_remote(&socks).is_err(),
            "parse_remote(socks) must reject SSRF host: {h}"
        );

        let plain = h.trim_start_matches('[').trim_end_matches(']');
        let json_sub = json!({
            "outbounds": [{
                "type": "socks",
                "tag": "ssrf",
                "server": plain,
                "server_port": 1080
            }]
        })
        .to_string();
        assert!(
            parse_remote(&json_sub).is_err(),
            "parse_remote(json) must reject SSRF host: {h}"
        );
    }

    // Remote subscriptions must also reject local interface binding / raw configs / direct / chain.
    for forbidden in [
        json!({"type":"direct","tag":"d"}).to_string(),
        json!({"type":"chain","list":[1,2]}).to_string(),
        json!({"type":"socks","tag":"b","server":"93.184.216.34","server_port":1080,"bind_interface":"eth0"}).to_string(),
        json!({"type":"socks","tag":"b","server":"93.184.216.34","server_port":1080,"inet4_bind_address":"127.0.0.1"}).to_string(),
        json!({"protocol":"freedom","tag":"f"}).to_string(),
        json!({"protocol":"blackhole","tag":"b"}).to_string(),
    ] {
        assert!(
            parse_remote(&forbidden).is_err(),
            "parse_remote must reject privileged/local profile: {forbidden}"
        );
    }
}

#[test]
fn hostile_clash_yaml_bombs_and_dangerous_fields() {
    // 1. Anchor/alias billion-laughs YAML bomb (sequence and mapping variants).
    let billion_laughs = "\
proxies:
  - &a [\"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\", \"lol\"]
  - &b [*a, *a, *a, *a, *a, *a, *a, *a]
  - &c [*b, *b, *b, *b, *b, *b, *b, *b]
  - &d [*c, *c, *c, *c, *c, *c, *c, *c]
";
    assert!(parse(billion_laughs).is_err());

    let mapping_alias_bomb = "\
defs:
  a: &a { k1: x, k2: y }
  b: &b { m1: *a, m2: *a }
  c: &c { m1: *b, m2: *b }
proxies:
  - <<: *c
    name: p1
    type: socks5
    server: 93.184.216.34
    port: 1080
";
    assert!(parse(mapping_alias_bomb).is_err());

    // 2. YAML merge key `<<` and custom tags.
    let merge_key = "\
proxies:
  - name: p1
    type: socks5
    server: 93.184.216.34
    port: 1080
    <<: { server: 127.0.0.1 }
";
    assert!(parse(merge_key).is_err());

    let tagged_yaml = "\
proxies:
  - !evil
    name: p1
    type: socks5
    server: 93.184.216.34
    port: 1080
";
    assert!(parse(tagged_yaml).is_err());

    // 3. Multi-document YAML stream.
    let multi_doc = "\
---
proxies:
  - name: p1
    type: socks5
    server: 93.184.216.34
    port: 1080
---
proxies: []
";
    assert!(parse(multi_doc).is_err());

    // 4. Extreme nesting depth (> MAX_DEPTH = 32).
    let deep_yaml = format!("proxies:\n  - {}1{}\n", "[".repeat(40), "]".repeat(40));
    assert!(parse(&deep_yaml).is_err());

    // 5. Duplicate keys inside a proxy object and at root.
    let dup_proxy_key = "\
proxies:
  - name: p1
    type: socks5
    server: 93.184.216.34
    server: 127.0.0.1
    port: 1080
";
    assert!(parse(dup_proxy_key).is_err());

    let dup_root_key = "\
proxies:
  - name: p1
    type: socks5
    server: 93.184.216.34
    port: 1080
proxies: []
";
    assert!(parse(dup_root_key).is_err());

    // 6. Dangerous proxy options: skip-cert-verify, allow-insecure, file paths, tproxy-port, external-ui.
    for extra in [
        "    skip-cert-verify: true",
        "    allow-insecure: true",
        "    certificate-path: /etc/passwd",
        "    private-key-path: C:\\Windows\\win.ini",
        "    external-ui: /tmp/evil",
        "    tproxy-port: 7893",
        "    interface-name: eth0",
    ] {
        let doc = format!(
            "\
proxies:
  - name: hostile
    type: trojan
    server: 93.184.216.34
    port: 443
    password: secret
    sni: example.org
{extra}
"
        );
        assert!(
            parse(&doc).is_err(),
            "Clash YAML must reject dangerous proxy field: {extra}"
        );
    }

    // 7. Top-level Clash daemon fields (external-ui, tproxy-port) must never leak into parsed profiles.
    let top_level_noise = "\
tproxy-port: 7893
external-ui: /tmp/evil
external-controller: 0.0.0.0:9090
proxies:
  - name: clean
    type: trojan
    server: 93.184.216.34
    port: 443
    password: secret
    sni: example.org
";
    let parsed = parse_remote(top_level_noise).unwrap();
    assert_eq!(parsed.len(), 1);
    let dumped = serde_json::to_string(&parsed[0].settings).unwrap();
    assert!(!dumped.contains("external-ui"));
    assert!(!dumped.contains("tproxy-port"));
    assert!(!dumped.contains("external-controller"));

    // 8. Private address inside Clash YAML rejected by parse_remote.
    let private_clash = "\
proxies:
  - name: internal
    type: trojan
    server: 192.168.1.10
    port: 443
    password: secret
    sni: example.org
";
    assert!(parse_remote(private_clash).is_err());

    // 9. Oversized scalar (> 65536 bytes).
    let giant_scalar = format!(
        "proxies:\n  - name: \"{}\"\n    type: socks5\n    server: 93.184.216.34\n    port: 1080\n",
        "a".repeat(70_000)
    );
    assert!(parse(&giant_scalar).is_err());
}

#[test]
fn hostile_strict_json_limits_and_edge_cases() {
    // 1. Depth 33+ arrays and objects.
    let deep_arr = format!("{}1{}", "[".repeat(33), "]".repeat(33));
    assert!(strict_json(deep_arr.as_bytes(), MAX_FRAME).is_err());

    let mut deep_obj = String::new();
    for _ in 0..33 {
        deep_obj.push_str(r#"{"a":"#);
    }
    deep_obj.push('1');
    for _ in 0..33 {
        deep_obj.push('}');
    }
    assert!(strict_json(deep_obj.as_bytes(), MAX_FRAME).is_err());

    // 2. Exceeding MAX_NODES (250_000) nodes in an array: [0,0,...] (250_001 elements + 1 root = 250_002 nodes).
    let mut many_nodes = String::with_capacity(500_010);
    many_nodes.push('[');
    for i in 0..=MAX_NODES {
        if i > 0 {
            many_nodes.push(',');
        }
        many_nodes.push('0');
    }
    many_nodes.push(']');
    assert!(strict_json(many_nodes.as_bytes(), MAX_FRAME).is_err());

    // 3. Duplicate keys at every level, including Unicode-escaped aliases.
    for dup in [
        r#"{"a":1,"a":2}"#,
        r#"{"a":1,"\u0061":2}"#,
        r#"{"outer":{"k":true,"k":false}}"#,
        r#"[{"inner":[{"z":1,"\u007a":2}]}]"#,
    ] {
        assert!(strict_json(dup.as_bytes(), 1024).is_err(), "dup={dup}");
    }

    // 4. Trailing data after valid root value.
    for trailing in ["{}{}", "{} 1", "[] null", "true false", "123 456"] {
        assert!(
            strict_json(trailing.as_bytes(), 1024).is_err(),
            "trailing={trailing}"
        );
    }

    // 5. Key length > 1024 bytes.
    let huge_key = format!(r#"{{"{}":1}}"#, "k".repeat(1025));
    assert!(strict_json(huge_key.as_bytes(), 4096).is_err());
    let ok_key = format!(r#"{{"{}":1}}"#, "k".repeat(1024));
    assert!(strict_json(ok_key.as_bytes(), 4096).is_ok());

    // 6. Unpaired UTF-16 surrogates and invalid UTF-8 bytes.
    for bad_str in [
        br#""\uD800""#.as_slice(),
        br#""\uDC00""#.as_slice(),
        br#""\uD800\uD800""#.as_slice(),
        br#""\uD83D""#.as_slice(),
        &[b'"', 0xff, 0xfe, b'"'],
    ] {
        assert!(strict_json(bad_str, 1024).is_err());
    }

    // 7. Max size budget enforced with LimitExceeded.
    assert_eq!(
        strict_json(br#"{"a":"1234567890"}"#, 8),
        Err(Error::LimitExceeded)
    );
}

#[test]
fn hostile_wireguard_ini_rejects_shell_hooks_and_private_remote_endpoints() {
    let valid_priv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let valid_pub = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

    // Dangerous shell execution / kernel table hooks must always be rejected.
    for hook in [
        "PreUp = calc.exe",
        "PostUp = powershell -c whoami",
        "PreDown = rm -rf /",
        "PostDown = sh -c id",
        "SaveConfig = true",
        "Table = off",
    ] {
        let ini = format!(
            "[Interface]\nPrivateKey = {valid_priv}\nAddress = 10.0.0.2/32\n{hook}\n[Peer]\nPublicKey = {valid_pub}\nEndpoint = 93.184.216.34:51820\n"
        );
        assert!(parse(&ini).is_err(), "WireGuard INI must reject: {hook}");
    }

    // Remote WireGuard INI pointing to private/loopback/metadata endpoint must be rejected by parse_remote.
    for ep in [
        "127.0.0.1:51820",
        "169.254.169.254:51820",
        "192.168.1.1:51820",
        "[::1]:51820",
        "localhost:51820",
        "router.local:51820",
        "hidden.onion:51820",
    ] {
        let ini = format!(
            "[Interface]\nPrivateKey = {valid_priv}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {valid_pub}\nEndpoint = {ep}\n"
        );
        assert!(
            parse_remote(&ini).is_err(),
            "parse_remote(WireGuard INI) must reject private/local endpoint: {ep}"
        );
    }

    // Excessive [Peer] sections (> 32) rejected with LimitExceeded.
    let mut many_peers = format!("[Interface]\nPrivateKey = {valid_priv}\nAddress = 10.0.0.2/32\n");
    for _ in 0..33 {
        many_peers.push_str(&format!(
            "[Peer]\nPublicKey = {valid_pub}\nEndpoint = 93.184.216.34:51820\n"
        ));
    }
    assert_eq!(parse(&many_peers), Err(Error::LimitExceeded));
}

#[test]
fn hostile_subscription_quota_overflow_negative_and_duplicates() {
    for bad in [
        "upload=-1; download=0; total=100; expire=1000",
        "upload=0; download=-5; total=100; expire=1000",
        "upload=0; download=0; total=-10; expire=1000",
        "upload=0; download=0; total=100; expire=-1",
        // u64::MAX + 1 overflow
        "upload=18446744073709551616",
        "download=999999999999999999999999999999",
        "total=18446744073709551616",
        // duplicate keys
        "upload=1; upload=2",
        "expire=100; expire=200",
    ] {
        assert_eq!(
            subscription_quota(bad),
            Err(Error::InvalidSubscription),
            "quota must reject: {bad}"
        );
    }
    // expire > i64::MAX must fail with LimitExceeded.
    assert_eq!(
        subscription_quota("expire=9223372036854775808"),
        Err(Error::LimitExceeded)
    );
    assert_eq!(
        subscription_quota("expire=18446744073709551615"),
        Err(Error::LimitExceeded)
    );
}
