//! Narrow Chrome route-capture bridge. The only output is a suggestion event.
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, Instant},
};
use throne_model::*;

const MAX_HEADERS: usize = 8192;
const MAX_BODY: usize = 65536;
const HOST: &str = "127.0.0.1:18472";

pub struct Bridge {
    cancel: Arc<AtomicBool>,
    pub inbox: Receiver<Capture>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Bridge {
    pub fn listen(site: &str) -> Result<Self> {
        let site = host(site)?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 18472)).map_err(|_| Error::Busy)?;
        listener.set_nonblocking(true).map_err(|_| Error::Io)?;
        let (tx, inbox) = mpsc::sync_channel(1);
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let worker=thread::Builder::new().name("capture".into()).spawn(move||{
            let start=Instant::now();
            while !flag.load(Ordering::Acquire) && start.elapsed()<Duration::from_secs(300){
                match listener.accept(){
                    Ok((mut conn,addr)) if addr.ip().is_loopback()=>{
                        let _=conn.set_nonblocking(false);
                        let _=conn.set_write_timeout(Some(Duration::from_millis(500)));
                        if let Ok((origin,capture))=read(&mut conn,&site){
                            let done=capture.is_some();
                            if let Some(capture)=capture && tx.try_send(capture).is_err(){break;}
                            let cors=origin.map(|s|format!("Access-Control-Allow-Origin: {s}\r\n")).unwrap_or_default();
                            let _=write!(conn,"HTTP/1.1 204 No Content\r\n{cors}Access-Control-Allow-Headers: content-type, x-throne-capture\r\nAccess-Control-Allow-Methods: POST, OPTIONS\r\nConnection: close\r\n\r\n");
                            if done{break;}
                        }else{
                            let _=conn.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                    }
                    Ok(_) => continue,
                    Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>thread::park_timeout(Duration::from_millis(80)),
                    Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,
                    _=>break,
                }
            }
        }).map_err(|_|Error::Io)?;
        Ok(Self {
            cancel,
            inbox,
            worker: Some(worker),
        })
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

struct Header {
    end: usize,
    length: usize,
    origin: Option<String>,
    options: bool,
}

fn parse_header(buf: &[u8]) -> Result<Option<Header>> {
    let bad = Error::InvalidInput;
    let mut storage = [httparse::EMPTY_HEADER; 40];
    let mut request = httparse::Request::new(&mut storage);
    let end = match request.parse(buf).map_err(|_| bad)? {
        httparse::Status::Complete(n) if n <= MAX_HEADERS => n,
        httparse::Status::Partial if buf.len() < MAX_HEADERS => return Ok(None),
        _ => return Err(bad),
    };
    if request.version != Some(1)
        || request.path != Some("/capture")
        || !matches!(request.method, Some("OPTIONS" | "POST"))
    {
        return Err(bad);
    }
    let mut fields = std::collections::HashMap::new();
    for header in request.headers {
        let key = header.name.to_ascii_lowercase();
        let val = std::str::from_utf8(header.value).map_err(|_| bad)?;
        if key == "transfer-encoding" || fields.insert(key, val).is_some() {
            return Err(bad);
        }
    }
    let get = |k: &str| fields.get(k).copied();
    if get("host") != Some(HOST) {
        return Err(bad);
    }
    let origin = get("origin")
        .map(|s| {
            let id = s.strip_prefix("chrome-extension://").ok_or(bad)?;
            if id.len() != 32 || !id.bytes().all(|c| (b'a'..=b'p').contains(&c)) {
                return Err(bad);
            }
            Ok(s.to_owned())
        })
        .transpose()?;
    let options = request.method == Some("OPTIONS");
    let length = get("content-length")
        .unwrap_or("0")
        .parse::<usize>()
        .map_err(|_| bad)?;
    if options {
        if length != 0 || origin.is_none() || get("access-control-request-method") != Some("POST") {
            return Err(bad);
        }
    } else if get("x-throne-capture") != Some("1")
        || !get("content-type").is_some_and(|s| {
            s.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("text/plain"))
        })
        || !(1..=MAX_BODY).contains(&length)
    {
        return Err(bad);
    }
    Ok(Some(Header {
        end,
        length,
        origin,
        options,
    }))
}

fn read(conn: &mut TcpStream, site: &str) -> Result<(Option<String>, Option<Capture>)> {
    let start = Instant::now();
    let mut buf = Vec::with_capacity(2048);
    let mut block = [0; 4096];
    let mut parsed = None;
    loop {
        let remaining = Duration::from_secs(2)
            .checked_sub(start.elapsed())
            .ok_or(Error::Timeout)?;
        conn.set_read_timeout(Some(remaining))
            .map_err(|_| Error::Io)?;
        let n = conn.read(&mut block).map_err(|_| Error::Io)?;
        if n == 0 {
            return Err(Error::InvalidInput);
        }
        buf.extend_from_slice(&block[..n]);
        if parsed.is_none() {
            parsed = parse_header(&buf)?;
        }
        if let Some(h) = &parsed {
            if buf.len() > h.end + h.length {
                return Err(Error::InvalidInput);
            }
            if buf.len() == h.end + h.length {
                if h.options {
                    return Ok((h.origin.clone(), None));
                }
                let capture = serde_json::from_value(strict_json(&buf[h.end..], MAX_BODY)?)
                    .map_err(|_| Error::InvalidInput)?;
                return Ok((
                    h.origin.clone(),
                    Some(throne_routing::validate_capture(capture, site)?),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_message_boundary() {
        let headers = "POST /capture HTTP/1.1\r\nHost: 127.0.0.1:18472\r\nX-Throne-Capture: 1\r\nContent-Type: text/plain;charset=UTF-8\r\nContent-Length: 2\r\n";
        assert!(parse_header(headers.as_bytes()).unwrap().is_none());
        for bad in [
            "Content-Length: 2",
            "Origin: https://site.example",
            "Transfer-Encoding: chunked",
            "Host: localhost",
            "Origin: chrome-extension://invalid",
        ] {
            assert!(parse_header(format!("{headers}{bad}\r\n\r\n").as_bytes()).is_err());
        }
        let msg =
            format!("{headers}Origin: chrome-extension://abcdefghijklmnopabcdefghijklmnop\r\n\r\n");
        assert_eq!(parse_header(msg.as_bytes()).unwrap().unwrap().length, 2);
    }

    #[test]
    fn actual_loopback_request() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let sender = thread::spawn(move || {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let body = r#"{"site":"example.org","events":[{"host":"cdn.example.org","reason":"http_error"}],"blocked":0,"observed":[]}"#;
            write!(stream,"POST /capture HTTP/1.1\r\nHost: {HOST}\r\nX-Throne-Capture: 1\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",body.len(),body).unwrap();
        });
        let data = read(&mut listener.accept().unwrap().0, "example.org")
            .unwrap()
            .1
            .unwrap();
        assert_eq!(data.events[0].host, "cdn.example.org");
        sender.join().unwrap();
    }

    #[test]
    fn nonblocking_listener_accepts_delayed_preflight_and_post() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let sender = thread::spawn(move || {
            let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            // Simulate Chrome opening TCP before writing request bytes (triggers WSAEWOULDBLOCK on Windows
            // if accepted socket inherits non-blocking mode from the listener).
            thread::sleep(Duration::from_millis(40));
            let body = r#"{"site":"example.org","events":[{"host":"media.example.org","reason":"network_error"}],"blocked":1,"observed":["static.example.org"]}"#;
            write!(
                stream,
                "POST /capture HTTP/1.1\r\nHost: {HOST}\r\nOrigin: chrome-extension://abcdefghijklmnopabcdefghijklmnop\r\nX-Throne-Capture: 1\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        });
        let start = Instant::now();
        let mut conn = loop {
            match listener.accept() {
                Ok((c, _)) => break c,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(start.elapsed() < Duration::from_secs(2));
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept failed: {e}"),
            }
        };
        conn.set_nonblocking(false).unwrap();
        let (origin, data) = read(&mut conn, "example.org").unwrap();
        assert_eq!(
            origin.as_deref(),
            Some("chrome-extension://abcdefghijklmnopabcdefghijklmnop")
        );
        let capture = data.unwrap();
        assert_eq!(capture.events[0].host, "media.example.org");
        assert_eq!(capture.observed, vec!["static.example.org"]);
        sender.join().unwrap();
    }
}
