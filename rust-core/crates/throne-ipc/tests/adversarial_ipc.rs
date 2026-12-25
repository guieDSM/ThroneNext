use std::{path::Path, time::Duration};
use throne_ipc::{Client, Command, Request, Session, model::*, read, write};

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
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out
}

#[test]
fn hostile_wire_framing_attacks_never_panic_or_oom() {
    // 1. Extreme header lengths (0, u32::MAX, MAX_FRAME + 1) must be rejected immediately without OOM.
    for len in [0u32, (MAX_FRAME as u32) + 1, u32::MAX - 1, u32::MAX] {
        let header = len.to_le_bytes();
        assert_eq!(
            read::<Request>(&mut header.as_slice()).err(),
            Some(Error::InvalidFrame),
            "length header {len} must fail with InvalidFrame"
        );
    }

    // 2. Truncated length headers (1, 2, 3 bytes) and truncated payloads.
    for short in [
        vec![0x01],
        vec![0x01, 0x00],
        vec![0x01, 0x00, 0x00],
        vec![100, 0, 0, 0, b'{', b'"', b'a'],
    ] {
        assert_eq!(
            read::<Request>(&mut short.as_slice()).err(),
            Some(Error::InvalidFrame)
        );
    }

    // 3. Invalid UTF-8, invalid JSON, duplicate keys, deep nesting, unknown fields/commands.
    let deep = format!("{}0{}", "[".repeat(35), "]".repeat(35));
    let hostile_bodies: Vec<&[u8]> = vec![
        &[0xff, 0xfe, 0xfd, 0x80],
        b"{not json}",
        b"null",
        b"[]",
        b"{} {}",
        deep.as_bytes(),
        br#"{"version":1,"id":1,"id":2,"command":{"op":"hello"}}"#,
        br#"{"version":1,"id":1,"command":{"op":"hello"},"extra":true}"#,
        br#"{"version":1,"id":1,"command":{"op":"hello","extra":1}}"#,
        br#"{"version":1,"id":1,"command":{"op":"exec_shell","cmd":"whoami"}}"#,
        br#"{"version":1,"id":-1,"command":{"op":"hello"}}"#,
        br#"{"version":999999,"id":1,"command":{"op":"hello"}}"#,
    ];
    for body in hostile_bodies {
        let wire = frame(body);
        assert_eq!(
            read::<Request>(&mut wire.as_slice()).err(),
            Some(Error::InvalidFrame)
        );
    }

    // 4. Deterministic mutated wire fuzzing (250 frames).
    let mut seed_wire = Vec::new();
    write(&mut seed_wire, &Request::new(1, Command::Hello {})).unwrap();
    let mut rng = Rng(0x1bc0_cafe_dead_beef);
    for round in 0..250 {
        let mut buf = seed_wire.clone();
        match round % 4 {
            0 => {
                // Corrupt payload bytes while keeping valid framing length.
                let idx = 4 + (rng.next() as usize % (buf.len() - 4));
                buf[idx] ^= (rng.next() as u8) | 1;
            }
            1 => {
                // Truncate randomly.
                let cut = 1 + (rng.next() as usize % (buf.len() - 1));
                buf.truncate(cut);
            }
            2 => {
                // Random garbage payload of small size.
                let len = 1 + (rng.next() as usize % 64);
                let mut payload = vec![0u8; len];
                for b in &mut payload {
                    *b = rng.next() as u8;
                }
                buf = frame(&payload);
            }
            _ => {
                // Append NUL / control bytes inside payload.
                let mut payload = buf[4..].to_vec();
                payload.push(0);
                buf = frame(&payload);
            }
        }
        let _ = read::<Request>(&mut buf.as_slice());
    }
}

#[test]
fn hostile_session_replay_and_burst_500_commands() {
    let mut session = Session::default();

    // Wrong protocol versions rejected before and after handshake.
    for bad_ver in [0u16, 2, u16::MAX] {
        let req = Request {
            version: bad_ver,
            id: 1,
            command: Command::Hello {},
        };
        assert_eq!(session.accept(&req), Err(Error::VersionMismatch));
    }

    // id == 0 rejected even on Hello.
    assert_eq!(
        session.accept(&Request::new(0, Command::Hello {})),
        Err(Error::Conflict)
    );

    // Non-Hello before handshake rejected.
    assert_eq!(
        session.accept(&Request::new(1, Command::Status {})),
        Err(Error::HandshakeRequired)
    );
    assert_eq!(
        session.accept(&Request::new(1, Command::Shutdown {})),
        Err(Error::HandshakeRequired)
    );

    // Complete handshake at id = 1.
    session.accept(&Request::new(1, Command::Hello {})).unwrap();

    // Duplicate Hello after handshake MUST be rejected.
    assert_eq!(
        session.accept(&Request::new(2, Command::Hello {})),
        Err(Error::Conflict)
    );

    // Replay and non-monotonic IDs rejected.
    assert_eq!(
        session.accept(&Request::new(0, Command::Status {})),
        Err(Error::Conflict)
    );
    assert_eq!(
        session.accept(&Request::new(1, Command::Status {})),
        Err(Error::Conflict)
    );

    // Stream a rapid burst of 500 encoded commands over a single wire buffer.
    let mut wire = Vec::new();
    for i in 2u64..=501 {
        let cmd = match i % 5 {
            0 => Command::Status {},
            1 => Command::Groups {},
            2 => Command::Routes {},
            3 => Command::Backups {},
            _ => Command::Settings {},
        };
        write(&mut wire, &Request::new(i, cmd)).unwrap();
    }

    let mut cursor = wire.as_slice();
    let mut accepted = 0usize;
    while let Some(req) = read::<Request>(&mut cursor).unwrap() {
        session.accept(&req).unwrap();
        accepted += 1;
    }
    assert_eq!(accepted, 500);

    // Replay of any previous ID (1, 250, 501) still rejected after burst.
    for replay in [0, 1, 250, 501] {
        assert_eq!(
            session.accept(&Request::new(replay, Command::Status {})),
            Err(Error::Conflict)
        );
    }
    // Next monotonic ID succeeds.
    session
        .accept(&Request::new(502, Command::Shutdown {}))
        .unwrap();
}

#[test]
fn truncated_max_frame_header_and_hostile_client_connect_paths() {
    // 1. Truncated frame claiming full MAX_FRAME (16 MiB) with only 4 bytes of payload
    //    must fail cleanly without pre-allocating 16 MiB (XCORE-08).
    let mut truncated_max = Vec::with_capacity(8);
    truncated_max.extend_from_slice(&(MAX_FRAME as u32).to_le_bytes());
    truncated_max.extend_from_slice(b"{\"a\"");
    assert_eq!(
        read::<Request>(&mut truncated_max.as_slice()).err(),
        Some(Error::InvalidFrame)
    );

    // 2. Client::connect must reject relative, UNC, device, and traversal paths (XCORE-15).
    for bad in [
        "throne-core.exe",
        "./throne-core",
        "../throne-core.exe",
        r"\\evil-host\share\throne-core.exe",
        r"\\?\UNC\evil-host\share\throne-core.exe",
        r"\\.\PhysicalDrive0",
        r"C:\bad\..\throne-core.exe",
        r"C:\bad\.\throne-core.exe",
    ] {
        assert_eq!(
            Client::connect(Path::new(bad), None, None, Duration::from_millis(200)).err(),
            Some(Error::InvalidInput),
            "Client::connect must reject hostile executable path: {bad}"
        );
    }
    #[cfg(windows)]
    {
        // Reject non-.exe on Windows.
        assert_eq!(
            Client::connect(
                Path::new(r"C:\Windows\System32\cmd.bat"),
                None,
                None,
                Duration::from_millis(200),
            )
            .err(),
            Some(Error::InvalidInput)
        );
    }
}
