use serde_json::json;
use throne_model::*;
use throne_subscription::*;

const UUID: &str = "d1260753-5128-41d5-bf12-7f874b783b92";
const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

#[test]
fn parse_schemes_and_round_trip() {
    let cases = [
        ("socks4a://host.example:1080#SOCKS", "socks"),
        ("socks5://u:p@127.0.0.1:1090", "socks"),
        ("https://u:pw@server.example:443#Name%20Here", "http"),
        ("ss://aes-256-gcm:p%40ss@host.example:443", "shadowsocks"),
        (
            "trojan://a%3Ab@host.example:443?type=ws&path=%2Fx&sni=host.example",
            "trojan",
        ),
        (
            "vless://ID@host.example:443?security=tls&type=grpc&serviceName=echo",
            "vless",
        ),
        (
            "vless://ID@host.example:443?security=tls&type=xhttp&path=%2Fx&extra=%7B%22xPaddingBytes%22%3A%2210-30%22%7D",
            "xray",
        ),
        ("vmess://ID@host.example:8080?type=ws&path=%2F", "vmess"),
        (
            "hysteria://host.example:443?auth=abc&upmbps=10&downmbps=10",
            "hysteria",
        ),
        (
            "hy2://a:b@host.example:443?obfs=salamander&obfs-password=123",
            "hysteria2",
        ),
        (
            "tuic://ID:pw@host.example:443?congestion_control=bbr",
            "tuic",
        ),
        ("anytls://pw@host.example:443?sni=site.example", "anytls"),
        (
            "mierus://u:p@host.example?port=443&protocol=TCP&port=600-800&protocol=TCP",
            "mieru",
        ),
        ("naive+quic://u:p@host.example:443", "naive"),
        ("juicity://ID:p@host.example:443", "juicity"),
        ("tt://u:p@host.example:443?health_check=true", "trusttunnel"),
        ("shadowtls://:pw@host.example:443?version=3", "shadowtls"),
        ("ssh://u:p@[2001:db8::1]:22", "ssh"),
        (
            "ts://tailscale?hostname=desktop&auth_key=example&ephemeral=true",
            "tailscale",
        ),
        (
            "hysteria2://pw@[2001:db8::1]:1000-2000,3000?sni=server.example",
            "hysteria2",
        ),
        (
            "wg://host.example:51820?private_key=KEY&public_key=KEY&local_address=10.0.0.2%2F32&reserved=1,2,3&jc=3",
            "wireguard",
        ),
    ];
    let mut entries = Vec::new();
    for (link, protocol) in cases {
        let s = link.replace("ID", UUID).replace("KEY", KEY);
        let p = parse_link(&s).unwrap_or_else(|e| panic!("{protocol} {e}"));
        assert_eq!(p.kind.as_str(), protocol);
        let native = export(std::slice::from_ref(&p), true, false).unwrap();
        assert!(!native.0.starts_with("throne:"), "{protocol}");
        assert_eq!(parse_link(&native.0).unwrap(), p);
        assert!(!format!("{p:?}").contains("host.example"));
        entries.push(p);
    }
    for (links, b64) in [(false, false), (true, false), (true, true)] {
        let data = export(&entries, links, b64).unwrap();
        assert_eq!(parse(&data.0).unwrap(), entries);
    }
}

#[test]
fn local_dial_and_tls_options_round_trip_with_explicit_overrides() {
    let link = "trojan://fixture@host.example:443?tls_fragment=false&tls_tricks=false&bind_interface=Wi-Fi%202&reuse_addr=true&inet4_bind_address=10.1.0.2&inet6_bind_address=fd00%3A%3A1&ech_enabled=true&ech_server_name=ech.example";
    let p = parse_link(link).unwrap();
    assert_eq!(p.settings["tls"]["tls_tricks"]["mixedcase_sni"], false);
    assert_eq!(p.settings["tls"]["fragment"], false);
    assert_eq!(p.settings["bind_interface"], "Wi-Fi 2");
    let exported = export(std::slice::from_ref(&p), true, false).unwrap();
    assert!(exported.0.starts_with("trojan:"));
    assert_eq!(parse_link(&exported.0).unwrap(), p);
    assert_eq!(parse_remote(link), Err(Error::Unsupported));
    for item in [
        "bind_interface=..%2Fetc",
        "bind_interface=LAN%3Bcmd",
        "inet4_bind_address=fd00%3A%3A1",
        "inet6_bind_address=127.0.0.1",
        "tls_tricks=no",
        "ech_enabled=true&ech_server_name=bad%2Fname",
    ] {
        assert!(parse_link(&format!("trojan://fixture@host.example:443?{item}")).is_err());
    }
}

#[test]
fn shadowsocks_and_v2rayn() {
    let encoded = encode64(b"chacha20-ietf-poly1305:secret:fixture");
    let one = parse_link(&format!("ss://{encoded}@example.org:443#test")).unwrap();
    let all = encode64(b"chacha20-ietf-poly1305:secret:fixture@example.org:443");
    assert_eq!(one, parse_link(&format!("ss://{all}#test")).unwrap());
    let sip = json!({"version":1,"servers":[{"id":"1","remarks":"test","server":"example.org","server_port":443,"method":"chacha20-ietf-poly1305","password":"secret:fixture","plugin":""}]});
    assert_eq!(parse(&sip.to_string()).unwrap(), [one]);
    let v2 = json!({"v":"2","ps":"Test","add":"example.org","port":"443","id":UUID,"aid":0,"net":"ws","tls":"tls","host":"cdn.example","path":"/ws"});
    let vmess = parse_link(&format!("vmess://{}", encode64(v2.to_string().as_bytes()))).unwrap();
    assert_eq!(
        vmess.settings["transport"]["headers"]["Host"],
        "cdn.example"
    );
}

#[test]
fn clash_and_wireguard() {
    let doc = "proxies:\n  - {name: One, type: ss, server: node.example, port: 443, cipher: aes-256-gcm, password: 001234}\n  - name: Next\n    type: trojan\n    server: next.example\n    port: 443\n    password: fixture\n";
    let proxies = parse(doc).unwrap();
    assert_eq!(proxies[0].settings["password"], "001234");
    assert_eq!(proxies.len(), 2);
    let wg = format!(
        "[Interface]\nPrivateKey = {KEY}\nAddress = 10.0.0.2/32, fd00::1/128\nMTU = 1400\nJc = 4\n[Peer]\nPublicKey = {KEY}\nEndpoint = [2001:db8::1]:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
    );
    let p = parse(&wg).unwrap();
    assert_eq!(p[0].settings["peers"][0]["port"], 51820);
    assert_eq!(p[0].settings["amnezia_wg"]["jc"], 4);
    assert!(parse(&format!("{wg}PreUp = blocked")).is_err());
}

#[test]
fn refuse_aliases_dangerous_options_and_invalid_subscriptions() {
    for s in [
        "",
        "[]",
        "http://127.0.0.1:0",
        "https://node.example?security=none",
        "http://node.example?unknown=abc",
        "trojan://x@a.example:443?peer=foo.example&sni=example.org",
        "trojan://x@a.example:443?type=ws&host=a&headers=Host%7Cb",
        "trojan://x@a.example:443?tls_certificate_path=file",
        "hysteria2://x@a.example:1-2?mport=3-4",
        "ts://tailscale?state_directory=a",
        "trojan://x@a.example:443?insecure=1",
        "ssh://user@host.example:22?private_key_path=secret",
        "ss://not-valid",
        "vless://bad@a.example:8443",
        "socks://one.example:8080\nbad://x",
        "trojan://secret@a.example:443?sni=a&sni=b",
        "trojan://secret@a.example:443?type=ws&path=%0a",
        "http://example.org/subscription?token=private",
        "proxies: [&a {type: socks5, server: host, port: 123}, *a]",
        "proxies:\n  - type: http\n    server: a\n    server: b\n    port: 80",
        "proxies: !!seq [1, 2]",
        "proxies: []\n---\nproxies: []",
        r#"{"type":"socks","server":"x","server_port":80,"server_port":81}"#,
    ] {
        assert!(parse(s).is_err(), "{s}");
    }
    let deep = format!("proxies: {}0{}", "[".repeat(80), "]".repeat(80));
    assert!(parse(&deep).is_err());
    for local in [
        "socks://127.0.0.1:80",
        "http://router.local:80",
        r#"{"type":"chain","list":[1]}"#,
        r#"{"protocol":"freedom"}"#,
        r#"{"outbounds":[{"type":"direct","tag":"plain"}],"route":{"final":"plain"}}"#,
        "ts://tailscale?ephemeral=true",
    ] {
        assert!(parse(local).is_ok());
        assert!(parse_remote(local).is_err());
    }
}

#[test]
fn preserve_credentials_headers_and_private_json_options() {
    let link = "https://user%3A%23:p%40ss%3F%26%2B%3A%25@[2001:db8::1]:8443?headers=Foo%2CBar#%D0%A2%D0%B5%D1%81%D1%82";
    let mut p = parse_link(link).unwrap();
    assert_eq!(p.settings["username"], "user:#");
    assert_eq!(p.settings["password"], "p@ss?&+:%");
    let encoded = export(std::slice::from_ref(&p), true, false).unwrap();
    assert!(encoded.0.starts_with("https://"));
    assert_eq!(parse_link(&encoded.0).unwrap(), p);
    p.settings["tls"]["certificate"] = json!(["fixture"]);
    let portable = export(std::slice::from_ref(&p), true, false).unwrap();
    assert!(portable.0.starts_with("throne://add/"));
    assert_eq!(parse_link(&portable.0).unwrap(), p);
    for url in [
        "https://host.example?headers=Host%2Cfoo%2Chost%2Cbar",
        "socks5://host.example:1080?connect_timeout=9999h",
        "ss://aes-128-gcm:fixture@host.example:443?plugin=v2ray-plugin%3Bcert%3Dfile",
        "trojan://pw@host.example:443?tls_min_version=1.3&tls_max_version=1.2",
        "proxies: [{type: socks5, port: 80, server: node.example, dialer-proxy: unsupported}]",
        "proxies: [{type: http, port: 80, server: node.example, tls: []}]",
    ] {
        assert!(parse(url).is_err(), "{url}");
    }
}

#[test]
fn sources_are_validated_and_do_not_fetch() {
    let encoded = encode64(b"https://one.example/token#Name%20One\nhttps://two.example/token");
    assert!(sources(&format!("throne://addsub/{encoded}")).is_err());
    let parsed = sources(&format!("throne://remoteRoute/{encoded}")).unwrap();
    assert_eq!(parsed[0].1, "Name One");
    assert_eq!(parsed[0].0.0, "https://one.example/token");
    assert!(!format!("{parsed:?}").contains("token"));
    assert!(
        sources(&format!(
            "throne://addsub/{}",
            encode64(b"https://169.254.169.254/")
        ))
        .is_err()
    );
}

#[test]
fn refresh_does_not_storm_after_clock_changes() {
    use std::time::Duration;
    assert!(!refresh_due(1, 0, 29, None));
    assert!(refresh_due(10, 20, 30, None));
    assert!(!refresh_due(10, 20, 30, Some(Duration::from_secs(100))));
    assert!(refresh_due(1900, 100, 30, Some(Duration::from_secs(301))));
    assert!(!refresh_due(1899, 100, 30, None));
}
