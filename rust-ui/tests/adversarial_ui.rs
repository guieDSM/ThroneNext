//! Deterministic adversarial, corrupt-state, ReDoS and boundary test suite
//! covering `rust-ui` modules without network access or side effects.
use std::{
    collections::VecDeque,
    ffi::OsString,
    fs,
    path::Path,
    time::{Duration, Instant},
};
use throne_ui::{
    core_client::{Backend, Command, CoreClient, Event, Frame, Reply, Request, WireLevel, dto},
    files::{self, Destination},
    forms::{Composite, GroupForm, ProfileForm},
    i18n::Lang,
    journal::{Journal, LogFilter},
    model::{Entry, Id, Level, Profile},
    platform::Action,
    preferences::{Options, Preferences, atomic_write},
    routes::{Document, Target},
    search::{Filter, ProfileIndex, Sort},
    state::{Effect, Phase, Purpose, Store},
    validation::{self, Checked, Issue},
};

fn crc32(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    let mut crc_input = Vec::with_capacity(4 + payload.len());
    crc_input.extend_from_slice(kind);
    crc_input.extend_from_slice(payload);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
}

fn synthetic_png_header(width: u32, height: u32) -> Vec<u8> {
    let mut png = Vec::from([0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(
        &mut png,
        b"IDAT",
        &[0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
    );
    png_chunk(&mut png, b"IEND", &[]);
    png
}

fn log_entry(message: &str, level: Level, time: i64) -> Entry {
    Entry {
        time,
        level,
        message: message.to_owned(),
    }
}

#[derive(Default)]
struct ScriptedClient {
    sent: std::cell::RefCell<Vec<Request>>,
    inbound: VecDeque<Checked<Frame>>,
}

impl CoreClient for ScriptedClient {
    fn submit(&self, request: Request) -> Checked<()> {
        self.sent.borrow_mut().push(request);
        Ok(())
    }

    fn poll(&mut self) -> Checked<Option<Frame>> {
        self.inbound.pop_front().transpose()
    }

    async fn receive(&mut self) -> Checked<Frame> {
        self.inbound.pop_front().unwrap_or(Err(Issue::Offline))
    }
}

#[test]
fn journal_strips_bidi_ansi_and_control_spoofing_and_blocks_marker_evasion() {
    let mut log = Journal::new(100);
    let cases = [
        ("ok\u{202e}txt.exe", "oktxt.exe"),
        ("a\u{202a}b\u{202b}c\u{202c}d\u{202d}e\u{202e}f", "abcdef"),
        ("a\u{2066}b\u{2067}c\u{2068}d\u{2069}e", "abcde"),
        (
            "a\u{200e}b\u{200f}c\u{061c}d\u{200b}e\u{200c}f\u{200d}g\u{feff}h\u{2060}i",
            "abcdefghi",
        ),
        ("prefix \x1b[31;1mred\x1b[0m suffix", "prefix red suffix"),
        ("osc\x1b]0;fake title\x07end", "oscend"),
        ("st\x1b]8;;https://evil.invalid\x1b\\link", "stlink"),
        ("dcs\x1bP1$q\x1b\\ok", "dcsok"),
        ("c1\u{009b}31mclean", "c1clean"),
        ("charset\x1b(Bplain", "charsetplain"),
        ("trunc\x1b[31", "trunc"),
        ("bell\x07nul\0cr\rlf\ntab\tend", "bellnulcr lf tab end"),
    ];
    for (idx, (raw, expected)) in cases.iter().enumerate() {
        log.push(log_entry(raw, Level::Info, idx as i64));
        let stored = &log.get(idx).unwrap().message;
        assert_eq!(stored, expected, "unexpected sanitized output for {raw:?}");
        assert!(
            !stored.chars().any(|c| {
                c.is_control()
                    || matches!(
                        c,
                        '\u{202a}'..='\u{202e}'
                            | '\u{2066}'..='\u{2069}'
                            | '\u{200e}'
                            | '\u{200f}'
                            | '\u{061c}'
                            | '\u{200b}'..='\u{200d}'
                            | '\u{feff}'
                            | '\u{2060}'
                    )
            }),
            "spoofing character survived in {stored:?}"
        );
    }

    // Secret keywords split with invisible/control/ANSI sequences must still redact.
    let mut secrets = Journal::new(64);
    for raw in [
        "pass\u{200b}word=supersecret",
        "to\u{202e}ken: abc123",
        "sec\x00ret=xyz",
        "auth\x1b[31morization: Bearer secret",
        "private\u{feff}_key=WGKEY",
        "pre\u{200e}shared=PSK",
        "u\u{061c}uid=550e8400-e29b-41d4-a716-446655440000",
        "h\u{2066}wid=DEVICE123",
        "vless://id@edge.example.org:443#n",
        "prefix 550e8400-e29b-41d4-a716-446655440000",
    ] {
        secrets.push(log_entry(raw, Level::Warn, 1));
    }
    let exported = secrets.export();
    for forbidden in [
        "supersecret",
        "abc123",
        "xyz",
        "WGKEY",
        "PSK",
        "550e8400-e29b-41d4-a716-446655440000",
        "DEVICE123",
        "edge.example.org",
    ] {
        assert!(
            !exported.contains(forbidden),
            "secret leaked in journal export: {forbidden} in {exported}"
        );
    }

    // Oversized multi-byte line is bounded cleanly on UTF-8 boundary.
    let mut huge = Journal::new(4);
    huge.push(log_entry(&"Я".repeat(10_000), Level::Info, 1));
    assert!(huge.get(0).unwrap().message.len() <= 4096);
    // Zero and usize::MAX limits are safely clamped.
    let zero = Journal::new(0);
    assert_eq!(zero.total(), 0);
    let mut capped = Journal::new(usize::MAX);
    for i in 0..10_050 {
        capped.push(log_entry("ok", Level::Debug, i));
    }
    assert_eq!(capped.total(), 10_000);
}

#[test]
fn journal_and_validation_resist_redos_and_huge_regex_patterns() {
    let mut log = Journal::new(5_000);
    for i in 0..5_000 {
        let msg = if i % 50 == 0 {
            format!("{}!", "a".repeat(64))
        } else {
            format!("session {i} ready")
        };
        log.push(log_entry(&msg, Level::Info, i));
    }

    let evil_patterns = [
        ("(a+)+$", 0),
        ("([a-zA-Z]+)*$", 5_000),
        ("((a+)+)+b", 0),
        ("(a|aa)+$", 0),
        ("^(a+)+b", 0),
    ];
    let started = Instant::now();
    for (pat, expected) in evil_patterns {
        log.filter(&LogFilter {
            text: pat.into(),
            regex: true,
            ..Default::default()
        });
        assert!(
            !log.invalid_pattern(),
            "valid linear pattern rejected: {pat}"
        );
        assert_eq!(log.len(), expected, "pattern={pat}");
    }
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "regex filtering took too long: {:?}",
        started.elapsed()
    );

    // Oversized (>512 bytes), invalid syntax, excessive nesting and DFA/size bombs fail closed.
    let deep_parens = format!("{}a{}", "(".repeat(40), ")".repeat(40));
    let long_valid = "a".repeat(512);
    let too_long = "a".repeat(513);
    assert!(validation::name_filter(&long_valid).is_ok());
    for bad in [
        too_long.as_str(),
        "[unclosed",
        "(abc",
        "*",
        "(?P<bad",
        "a{100}{100}{100}",
        "(.{1000}){200}",
        deep_parens.as_str(),
    ] {
        assert_eq!(
            validation::name_filter(bad).unwrap_err(),
            Issue::Pattern,
            "pattern should be rejected: {bad}"
        );
        log.filter(&LogFilter {
            text: bad.into(),
            regex: true,
            ..Default::default()
        });
        assert!(log.invalid_pattern());
        assert!(log.is_empty());
        assert!(log.export().is_empty());
    }
}

#[test]
fn preferences_handle_corrupt_oversized_and_unknown_files_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["ui.json", "demo.json"] {
        let path = dir.path().join(name);

        // Truncated JSON, invalid UTF-8, wrong types, unknown fields, duplicate keys.
        for payload in [
            b"".as_slice(),
            b"{",
            b"{\"lang\":",
            &[0xFF, 0xFE, 0xFD],
            b"{\"unknown_field\":true}",
            b"{\"lang\":\"en\",\"lang\":\"ru\"}",
            b"{\"log_limit\":\"huge\"}",
            b"{\"theme\":\"neon\"}",
            b"[]",
            b"null",
        ] {
            fs::write(&path, payload).unwrap();
            assert_eq!(
                Preferences::load(Some(&path)),
                Err(Issue::Storage),
                "expected Storage error for corrupt {name}: payload={payload:?}"
            );
            // Corrupt file must remain intact on load failure.
            assert_eq!(fs::read(&path).unwrap(), payload);
        }

        // Oversized (> 512 KiB) file.
        fs::write(&path, vec![b' '; 512 * 1024 + 1]).unwrap();
        assert_eq!(Preferences::load(Some(&path)), Err(Issue::Storage));

        // 15,000 favorites array must be rejected.
        let favs = (0..15_000)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        fs::write(&path, format!("{{\"favorites\":[{favs}]}}")).unwrap();
        assert_eq!(Preferences::load(Some(&path)), Err(Issue::Storage));

        // Out-of-bounds log_limit clamps cleanly.
        fs::write(&path, b"{\"log_limit\":999999999}").unwrap();
        assert_eq!(Preferences::load(Some(&path)).unwrap().log_limit, 10_000);
        fs::write(&path, b"{\"log_limit\":1}").unwrap();
        assert_eq!(Preferences::load(Some(&path)).unwrap().log_limit, 200);
    }

    // atomic_write must reject a directory target.
    assert_eq!(atomic_write(dir.path(), b"data"), Err(Issue::File));
    // Saving preferences with 15,000 favorites? Verify oversize serialized prefs rejected if > 512 KiB.
    let huge_prefs = Preferences {
        favorites: (0..100_000).collect(),
        ..Default::default()
    };
    let out = dir.path().join("huge.json");
    assert_eq!(huge_prefs.save(&out), Err(Issue::TooLarge));
    assert!(!out.exists());

    // Malformed CLI arguments fail cleanly.
    for args in [
        vec!["--core"],
        vec!["--core", "relative.exe"],
        vec!["--data-dir", "C:\\data"],
        vec!["--theme", "invalid"],
        vec!["--lang", "de"],
        vec!["--mock", "--empty"],
        vec!["--preview-dir", "out", "--empty"],
        vec!["--unknown"],
    ] {
        assert!(Options::parse(args.into_iter().map(OsString::from)).is_err());
    }
}

#[test]
fn files_reject_image_bombs_corrupt_images_and_hostile_har_or_import_files() {
    // 1. Corrupt/truncated PNG and JPEG inputs.
    for bytes in [
        b"".as_slice(),
        b"\x89PNG\r\n\x1a\n",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
        b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01",
        b"\xFF\xD8\xFF\xC0\x00\x11\x08\xFF\xFF\xFF\xFF\x03\x01\x22\x00",
        b"GIF89a\x01\x00\x01\x00\x00\x00\x00;",
        b"not an image at all",
    ] {
        assert_eq!(files::qr_text(bytes).unwrap_err(), Issue::NoQr);
    }

    // 2. PNG image bomb headers (exceeding 4096x4096 / 64 MiB limit).
    for (w, h) in [
        (100_000, 100_000),
        (50_000, 100),
        (100, 50_000),
        (4097, 4097),
    ] {
        let bomb = synthetic_png_header(w, h);
        assert_eq!(
            files::qr_text(&bomb).unwrap_err(),
            Issue::NoQr,
            "image bomb {w}x{h} was not rejected"
        );
    }

    // 3. Valid tiny PNG (< 21x21) fails cleanly as NoQr.
    let tiny = image::GrayImage::from_pixel(4, 4, image::Luma([255]));
    let mut tiny_png = std::io::Cursor::new(Vec::new());
    tiny.write_to(&mut tiny_png, image::ImageFormat::Png)
        .unwrap();
    assert_eq!(files::qr_text(tiny_png.get_ref()).unwrap_err(), Issue::NoQr);

    // 4. Oversized QR generation rejected.
    assert_eq!(files::qr(&"a".repeat(4097)).unwrap_err(), Issue::TooLarge);

    // 5. HAR with 20,000 invalid entries must complete quickly and fail closed.
    let mut invalid_har = String::from(r#"{"log":{"entries":["#);
    for i in 0..20_000 {
        if i > 0 {
            invalid_har.push(',');
        }
        invalid_har.push_str(r#"{"request":{"url":"javascript:alert(1)"}}"#);
    }
    invalid_har.push_str("]}}");
    let started = Instant::now();
    assert_eq!(
        files::har_hosts(invalid_har.as_bytes()).unwrap_err(),
        Issue::Address
    );
    assert!(started.elapsed() < Duration::from_secs(3));

    // HAR with 20,000 valid unique hosts is capped at 256 domains.
    let mut valid_har = String::from(r#"{"log":{"entries":["#);
    for i in 0..20_000 {
        if i > 0 {
            valid_har.push(',');
        }
        valid_har.push_str(&format!(
            r#"{{"request":{{"url":"https://h{i}.example.org/p?k=secret"}}}}"#
        ));
    }
    valid_har.push_str("]}}");
    let hosts = files::har_hosts(valid_har.as_bytes()).unwrap();
    assert_eq!(hosts.0.lines().count(), 256);
    assert!(!hosts.0.contains("secret"));

    // HAR with duplicate JSON keys is rejected by strict_json.
    assert_eq!(
        files::har_hosts(br#"{"log":{"entries":[]},"log":{"entries":[]}}"#).unwrap_err(),
        Issue::Json
    );

    // 6. Files: empty, reversed, non-UTF-8, directory, bad .srs, oversized file.
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        files::read(dir.path(), Destination::Auto).err(),
        Some(Issue::File)
    );

    let empty = dir.path().join("empty.txt");
    fs::write(&empty, b"").unwrap();
    assert!(matches!(
        files::read(&empty, Destination::Auto),
        Ok(files::FileResult::Read(secret, Destination::Auto)) if secret.0.is_empty()
    ));

    let reversed = dir.path().join("reversed.json");
    fs::write(&reversed, b"}}][{{").unwrap();
    assert!(files::read(&reversed, Destination::Auto).is_ok());
    // Parsing reversed content as Route fails cleanly.
    assert!(Document::parse("}}][{{", "x").is_err());

    let bad_utf8 = dir.path().join("bad.txt");
    fs::write(&bad_utf8, [0x80, 0x81, 0xFF]).unwrap();
    assert_eq!(
        files::read(&bad_utf8, Destination::Auto).err(),
        Some(Issue::Encoding)
    );

    let empty_srs = dir.path().join("rules.srs");
    fs::write(&empty_srs, b"").unwrap();
    assert_eq!(
        files::read(&empty_srs, Destination::RuleSet).err(),
        Some(Issue::File)
    );

    let wrong_srs = dir.path().join("rules.txt");
    fs::write(&wrong_srs, b"abc").unwrap();
    assert_eq!(
        files::read(&wrong_srs, Destination::RuleSet).err(),
        Some(Issue::File)
    );

    // Destination::Application rejects control / newline / bidi chars in path.
    assert_eq!(
        files::read(
            Path::new("C:\\dir\\app\u{202e}.exe"),
            Destination::Application
        )
        .err(),
        Some(Issue::Encoding)
    );
    assert_eq!(
        files::read(Path::new("C:\\dir\\a\nb.exe"), Destination::Application).err(),
        Some(Issue::Encoding)
    );
}

#[test]
fn store_handles_u64_max_sequence_repeats_rollbacks_and_5000_event_spam() {
    let mut store = Store::default();
    let mut client = ScriptedClient::default();

    // Put store in Online state without touching real IPC.
    client.inbound.push_back(Ok(Frame::Event {
        sequence: 1,
        event: Event::State(dto::Runtime {
            profile_id: Some(1),
            started_at: Some(100),
            ..Default::default()
        }),
    }));
    // Repeat, rollback, jump to u64::MAX, then replay/rollback after u64::MAX.
    for seq in [1, 0, u64::MAX, 1, 2, u64::MAX] {
        client.inbound.push_back(Ok(Frame::Event {
            sequence: seq,
            event: Event::Catalog,
        }));
    }
    while store.pump(&mut client) {}
    assert_ne!(store.link.phase, Phase::Offline);
    assert!(
        store.effects.is_empty(),
        "non-UI events should not queue effects"
    );

    // Spam 5,000 events (Stats, Test, Catalog, Log) into a fresh Store.
    let mut spam_store = Store::default();
    let mut spam_client = ScriptedClient::default();
    spam_client.inbound.push_back(Ok(Frame::Event {
        sequence: 1,
        event: Event::State(dto::Runtime {
            profile_id: Some(1),
            started_at: Some(100),
            ..Default::default()
        }),
    }));
    for n in 2..=5_001u64 {
        let event = match n % 4 {
            0 => Event::Stats(dto::Stats {
                at: n as i64,
                ..Default::default()
            }),
            1 => Event::Test {
                job_id: 1,
                result: dto::TestResult {
                    profile_id: n as Id,
                    ..Default::default()
                },
            },
            2 => Event::Catalog,
            _ => Event::Log {
                at: n as i64,
                level: WireLevel::Info,
                message: throne_ui::core_client::Log::Started,
                code: None,
            },
        };
        spam_client
            .inbound
            .push_back(Ok(Frame::Event { sequence: n, event }));
    }
    let mut log_effects = 0usize;
    while !spam_client.inbound.is_empty() {
        spam_store.pump(&mut spam_client);
        while let Some(effect) = spam_store.effects.pop_front() {
            assert!(
                matches!(effect, Effect::Event(Event::Log { .. })),
                "unexpected non-log event pushed into effects"
            );
            log_effects += 1;
        }
    }
    assert_eq!(log_effects, 1_250);
    assert!(spam_store.rates.len() <= 60);
    assert!(spam_store.test_results.len() <= dto::MAX_PROFILES);
    assert_ne!(spam_store.link.phase, Phase::Offline);

    // Unexpected response ID and protocol version error force fail-closed Offline.
    let mut bad_store = Store::default();
    let mut bad_client = ScriptedClient::default();
    bad_client.inbound.push_back(Ok(Frame::Response {
        id: 999,
        result: Reply::Ok,
    }));
    bad_store.pump(&mut bad_client);
    assert_eq!(bad_store.link.phase, Phase::Offline);
    assert_eq!(bad_store.issue, Some(Issue::Protocol));

    let mut ver_store = Store::default();
    let mut ver_client = ScriptedClient::default();
    ver_store.queue(Command::Hello {}, Purpose::Hello);
    ver_store.pump(&mut ver_client);
    ver_client.inbound.push_back(Ok(Frame::Error {
        id: 1,
        code: dto::Error::VersionMismatch,
    }));
    ver_store.pump(&mut ver_client);
    assert_eq!(ver_store.link.phase, Phase::Offline);
    assert_eq!(ver_store.issue, Some(Issue::Protocol));
}

#[test]
fn routes_reject_corrupt_oversized_nested_and_source_injected_documents() {
    let too_many_rules =
        vec![serde_json::json!({"domain":["a.org"],"action":"reject"}); dto::MAX_RULES + 1];
    let over_limit_doc = serde_json::json!({
        "kind": "throne-route-profile",
        "v": 1,
        "name": "Huge",
        "default_outbound": "proxy",
        "rules": too_many_rules,
    })
    .to_string();
    assert_eq!(
        Document::parse(&over_limit_doc, "Huge").unwrap_err(),
        Issue::InvalidRoute
    );

    let nested = format!("{}0{}", "[".repeat(80), "]".repeat(80));
    let raw_nested = format!(
        r#"{{"kind":"throne-route-profile","v":1,"name":"Deep","default_outbound":"proxy","rules":[{{"domain":{nested}}}]}}"#
    );
    assert_eq!(
        Document::parse(&raw_nested, "Deep").unwrap_err(),
        Issue::InvalidRoute
    );

    for bad in [
        "",
        "null",
        "{}",
        "[]",
        "[1,2,3]",
        "throne://route/!!!invalid!!!",
        r#"{"kind":"other","v":1,"name":"x","default_outbound":"proxy","rules":[]}"#,
        r#"{"kind":"throne-route-profile","v":99,"name":"x","default_outbound":"proxy","rules":[]}"#,
        r#"{"kind":"throne-route-profile","v":1,"name":"x","raw":"yes","route":{}}"#,
        r#"{"kind":"throne-route-profile","v":1,"name":"x","raw":true,"route":42}"#,
        r#"{"kind":"throne-route-profile","v":1,"name":"x","default_outbound":"proxy","rules":["not-obj"]}"#,
        r#"{"kind":"throne-route-profile","v":1,"name":"x","name":"y","default_outbound":"proxy","rules":[]}"#,
        r#"{"kind":"throne-route-profile","v":1,"name":"bad\u202ename","default_outbound":"proxy","rules":[]}"#,
    ] {
        assert!(
            Document::parse(bad, "Fallback").is_err(),
            "corrupt route accepted: {bad}"
        );
    }

    // Legacy outbound -999 fails closed on parse; remote_url injection is rejected in into_route().
    let bad_outbound = r#"{"kind":"throne-route-profile","v":1,"name":"BadOut","default_outbound":-999,"rules":[]}"#;
    assert_eq!(
        Document::parse(bad_outbound, "Bad").unwrap_err(),
        Issue::InvalidRoute
    );
    let injected_remote = r#"{"kind":"throne-route-profile","v":1,"name":"Inj","default_outbound":"proxy","rules":[],"remote_url":"https://evil.invalid"}"#;
    assert_eq!(
        Document::parse(injected_remote, "Inj")
            .unwrap()
            .into_route()
            .unwrap_err(),
        Issue::InvalidRoute
    );
    assert_eq!(
        Document::parse(&"x".repeat(dto::MAX_DOCUMENT + 1), "Big").unwrap_err(),
        Issue::TooLarge
    );

    // Malformed profile/group forms fail cleanly.
    let mut form = ProfileForm::new(0, dto::Protocol::Chain);
    form.name = "bad\u{202e}chain".into();
    form.composite = Some(Composite::Chain(vec![1]));
    assert_eq!(form.build().unwrap_err(), Issue::Name);

    let mut group = GroupForm::default();
    group.group.name = "Work".into();
    group.group.subscription = Some(dto::Secret("https://127.0.0.1/sub".into()));
    assert_eq!(group.build().unwrap_err(), Issue::Url);
}

#[test]
fn validation_and_ipc_reject_hostile_paths_ports_hosts_and_urls() {
    // Ports
    for bad in ["", "0", "-1", "65536", "999999", "443 ", "80\0", "abc"] {
        if bad == "443 " {
            assert_eq!(validation::port(bad), Ok(443));
        } else {
            assert_eq!(validation::port(bad), Err(Issue::Port), "port={bad:?}");
        }
    }

    // Hosts
    for bad in [
        "",
        " ",
        "127.1",
        "0177.0.0.1",
        "example.org/path",
        "example.org\\path",
        "user@example.org",
        "example.org?a=1",
        "example.org#frag",
        "-bad.org",
        "bad-.org",
        "a..b",
        "exam\u{202e}ple.org",
        "exam\u{200b}ple.org",
        "bad host.org",
    ] {
        assert_eq!(validation::host(bad), Err(Issue::Host), "host={bad:?}");
    }

    // Application paths (Windows devices, ADS, UNC, traversal, trailing dot/space, bidi)
    for bad in [
        "",
        "app.exe",
        r"..\evil.exe",
        r"C:\dir\..\evil.exe",
        r"C:\dir\.\app.exe",
        r"C:\dir.\app.exe",
        r"C:\dir \app.exe",
        r"C:\dir\CLOCK$.exe",
        r"C:\dir\CON.exe",
        r"C:\dir\AUX.exe",
        r"C:\dir\PRN.exe",
        r"C:\dir\NUL.exe",
        r"C:\dir\CONIN$.exe",
        r"C:\dir\CONOUT$.exe",
        r"C:\dir\COM1.exe",
        r"C:\dir\LPT9.exe",
        r"C:\dir:ads\app.exe",
        r"C:\dir\app.exe:stream",
        r"\\server\share\app.exe",
        "//server/share/app.exe",
        r"C:\dir\*.exe",
        "C:\\dir\\app\0.exe",
        "C:\\dir\\gpj\u{202e}exe.app",
        "C:\\dir\\app\u{200b}.exe",
        "C:\\dir\\app\n.exe",
    ] {
        assert_eq!(
            validation::application(bad),
            Err(Issue::Application),
            "app={bad:?}"
        );
        assert!(
            Target::from_line(&format!("process_path:{bad}")).is_err(),
            "route Target accepted hostile app={bad:?}"
        );
    }
    assert_eq!(
        validation::application(r"C:\Program Files\My App\client.exe").unwrap(),
        r"C:\Program Files\My App\client.exe"
    );
    assert_eq!(
        validation::application("/usr/local/bin/client").unwrap(),
        "/usr/local/bin/client"
    );

    // Backend::Process rejects hostile executable and directory paths before spawning.
    #[cfg(windows)]
    for bad_path in [
        r"relative\throne-core.exe",
        r"\\server\share\throne-core.exe",
        r"C:\dir\CLOCK$.exe",
        r"C:\dir\COM²\throne-core.exe",
        r"C:\dir\app.exe:stream",
        r"C:\dir\..\throne-core.exe",
        r"C:\dir\.\throne-core.exe",
        r"C:\dir.\throne-core.exe",
        "C:\\dir\\core\u{202e}.exe",
    ] {
        let backend = Backend::Process {
            executable: bad_path.into(),
            data_dir: None,
            engine_dir: None,
        };
        if bad_path.contains('²') {
            // COM² is not a Windows reserved device name; it must fail cleanly as Missing, not File.
            assert_eq!(backend.open(|| {}).err(), Some(Issue::Missing));
        } else {
            assert_eq!(
                backend.open(|| {}).err(),
                Some(Issue::File),
                "ipc accepted hostile path: {bad_path:?}"
            );
        }
    }

    // URLs
    for bad in [
        "javascript:alert(1)",
        "file:///C:/Windows/System32",
        "https://user:pass@example.org",
        "https://example.org:0/",
        "https://example.org\\path",
        "https://example.org/\r\nX-Injected: 1",
    ] {
        assert_eq!(validation::web_url(bad), Err(Issue::Url), "url={bad:?}");
    }

    // Search index remains safe with extreme/inverted port queries.
    let source = std::sync::Arc::new(vec![Profile {
        id: 1,
        group: 1,
        name: "Alpha".into(),
        protocol: "vless".into(),
        host: "a.example.org".into(),
        port: 443,
        country: "DE".into(),
        latency: Some(10),
        unavailable: false,
        traffic: 0,
        favorite: false,
    }]);
    let mut index = ProfileIndex::default();
    for query in ["port:99999", "port:500-100", "port:0", "port:abc-def"] {
        index.update(
            &source,
            &Filter {
                text: query.into(),
                sort: Sort::Name,
                ..Default::default()
            },
        );
        assert!(index.rows.is_empty(), "query={query}");
    }
}

#[test]
fn localization_covers_all_phases_actions_and_issues() {
    for phase in [
        Phase::Loading,
        Phase::Idle,
        Phase::Connecting,
        Phase::Online,
        Phase::Disconnecting,
        Phase::Recovering,
        Phase::Offline,
        Phase::Closing,
    ] {
        assert!(!Lang::Ru.phase(phase).is_empty());
        assert!(!Lang::En.phase(phase).is_empty());
        assert_ne!(Lang::Ru.phase(phase), Lang::En.phase(phase));
    }

    for action in [
        Action::Show,
        Action::Toggle,
        Action::Server,
        Action::Route,
        Action::Exception,
        Action::Proxy,
        Action::Tun,
        Action::Dns,
        Action::Settings,
        Action::Quit,
    ] {
        assert!(!action.label(Lang::Ru).is_empty());
        assert!(!action.label(Lang::En).is_empty());
        if action != Action::Tun {
            assert_ne!(action.label(Lang::Ru), action.label(Lang::En));
        }
    }

    for issue in [
        Issue::Name,
        Issue::Host,
        Issue::Port,
        Issue::Endpoint,
        Issue::NoListener,
        Issue::ProxyAuth,
        Issue::Tls,
        Issue::TimeServer,
        Issue::DnsAnswer,
        Issue::Dns,
        Issue::SystemDns,
        Issue::Bypass,
        Issue::Url,
        Issue::Interval,
        Issue::Address,
        Issue::Application,
        Issue::Duplicate,
        Issue::EmptySelection,
        Issue::InvalidRoute,
        Issue::InvalidProfile,
        Issue::Chain,
        Issue::Selector,
        Issue::Pattern,
        Issue::RuleTag,
        Issue::Checksum,
        Issue::Password,
        Issue::Uuid,
        Issue::Json,
        Issue::GroupNotEmpty,
        Issue::TooLarge,
        Issue::Encoding,
        Issue::Permission,
        Issue::Busy,
        Issue::Missing,
        Issue::Active,
        Issue::Last,
        Issue::Unsupported,
        Issue::Timeout,
        Issue::Offline,
        Issue::CoreExit,
        Issue::Protocol,
        Issue::Conflict,
        Issue::File,
        Issue::Clipboard,
        Issue::Shortcut,
        Issue::NoQr,
        Issue::Network,
        Issue::EngineMissing,
        Issue::EngineStopped,
        Issue::Recovery,
        Issue::Cancelled,
        Issue::Storage,
    ] {
        assert!(!Lang::Ru.error(issue).is_empty());
        assert!(!Lang::En.error(issue).is_empty());
        assert_ne!(Lang::Ru.error(issue), Lang::En.error(issue), "{issue:?}");
    }
}
