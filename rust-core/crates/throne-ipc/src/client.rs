use crate::{Command, Frame, Reply, Request, VERSION, encode, model::*, read, write_bytes};
use std::{
    io::{BufReader, Read},
    path::Path,
    process::{Child, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_OUTSTANDING: u64 = 4;

struct Process(Child);
impl Process {
    fn wait(&mut self, deadline: Instant) -> Result<()> {
        loop {
            if let Some(code) = self.0.try_wait().map_err(|_| Error::Io)? {
                return if code.success() {
                    Ok(())
                } else {
                    Err(Error::Unavailable)
                };
            }
            if Instant::now() >= deadline {
                return Err(Error::Timeout);
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        // Closing the pipes first lets the service roll back its network lease.
        // In case of a stuck daemon, hard exit also wakes its recovery watcher.
        if self
            .wait(Instant::now() + Duration::from_millis(500))
            .is_err()
        {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

type Bytes = Zeroizing<Vec<u8>>;

fn deadline(timeout: Duration) -> Result<Instant> {
    Instant::now()
        .checked_add(timeout)
        .ok_or(Error::InvalidInput)
}

/// An exclusive UI session. Keep this on a worker thread. Handshake and
/// shutdown wait for the child. Sending never waits for the daemon to read.
/// Drain frames continuously, including while no request is outstanding.
pub struct Client {
    outgoing: Option<SyncSender<Bytes>>,
    incoming: Receiver<Result<Option<Frame>>>,
    // Dropped after both channel ends, so the supervised process sees EOF.
    process: Process,
    capabilities: Capabilities,
    sent: u64,
    answered: u64,
    sequence: u64,
    failed: bool,
}

impl Client {
    /// Use the trusted installed executable and application-owned absolute
    /// directories. Never derive any of these arguments from imported data.
    pub fn connect(
        executable: &Path,
        data_dir: Option<&Path>,
        engine_dir: Option<&Path>,
        timeout: Duration,
    ) -> Result<Self> {
        let until = deadline(timeout)?;
        let native_exe = host_path(executable)?;
        #[cfg(windows)]
        if !native_exe
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
        {
            return Err(Error::InvalidInput);
        }
        let meta = native_exe
            .symlink_metadata()
            .map_err(|_| Error::Unavailable)?;
        #[cfg(windows)]
        let is_reparse = {
            use std::os::windows::fs::MetadataExt;
            meta.file_attributes() & 0x0400 != 0
        };
        #[cfg(not(windows))]
        let is_reparse = meta.file_type().is_symlink();
        if !meta.is_file() || is_reparse {
            return Err(Error::PermissionDenied);
        }
        let mut command = std::process::Command::new(&native_exe);
        command.arg("serve");
        for (option, dir) in [("--data-dir", data_dir), ("--engine-dir", engine_dir)] {
            if let Some(dir) = dir {
                let native_dir = host_path(dir)?;
                command.arg(option).arg(native_dir);
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        let mut process = Process(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|_| Error::Unavailable)?,
        );
        let mut input = process.0.stdin.take().ok_or(Error::Io)?;
        let mut output = BufReader::new(process.0.stdout.take().ok_or(Error::Io)?);
        let mut errors = process.0.stderr.take().ok_or(Error::Io)?;
        let (outgoing, writer) = mpsc::sync_channel::<Bytes>(MAX_OUTSTANDING as usize);
        let (reader, incoming) = mpsc::sync_channel(4);
        thread::Builder::new()
            .name("core-send".into())
            .spawn(move || {
                for bytes in writer {
                    if write_bytes(&mut input, &bytes).is_err() {
                        break;
                    }
                }
            })
            .map_err(|_| Error::Unavailable)?;
        thread::Builder::new()
            .name("core-receive".into())
            .spawn(move || {
                loop {
                    let mut frame = read::<Frame>(&mut output);
                    let end = !matches!(frame, Ok(Some(_)));
                    if matches!(frame, Ok(None)) {
                        // Startup can fail before hello (e.g. an existing owner).
                        // Only a recognized typed code is exposed to the UI.
                        let mut bytes = Zeroizing::new(Vec::new());
                        if errors.by_ref().take(96).read_to_end(&mut bytes).is_ok()
                            && !bytes.is_empty()
                        {
                            frame =
                                Err(serde_json::from_slice(&bytes).unwrap_or(Error::Unavailable));
                        }
                    }
                    if reader.send(frame).is_err() || end {
                        break;
                    }
                }
            })
            .map_err(|_| Error::Unavailable)?;
        let mut session = Self {
            process,
            outgoing: Some(outgoing),
            incoming,
            capabilities: Capabilities::default(),
            sent: 0,
            answered: 0,
            sequence: 0,
            failed: false,
        };
        session.enqueue(Command::Hello {})?;
        match session.receive(until.saturating_duration_since(Instant::now()))? {
            Some(Frame::Response {
                id: 1,
                result:
                    Reply::Hello {
                        version: VERSION,
                        max_frame: MAX_FRAME,
                        capabilities,
                    },
            }) => {
                session.capabilities = capabilities;
                Ok(session)
            }
            Some(Frame::Error { code, .. }) => Err(code),
            Some(Frame::Response {
                result: Reply::Hello { .. },
                ..
            }) => Err(Error::VersionMismatch),
            Some(_) => Err(Error::InvalidFrame),
            None => Err(Error::Timeout),
        }
    }

    pub fn capabilities(&self) -> &Capabilities {
        &self.capabilities
    }
    pub fn pending(&self) -> u64 {
        self.sent - self.answered
    }

    /// Returns the correlation ID. Busy means nothing was enqueued.
    pub fn send(&mut self, command: Command) -> Result<u64> {
        if matches!(command, Command::Hello {} | Command::Shutdown {}) {
            return Err(Error::InvalidInput);
        }
        self.enqueue(command)
    }

    fn enqueue(&mut self, command: Command) -> Result<u64> {
        if self.failed {
            return Err(Error::Unavailable);
        }
        if self.pending() >= MAX_OUTSTANDING {
            return Err(Error::Busy);
        }
        let id = self.sent.checked_add(1).ok_or(Error::LimitExceeded)?;
        let bytes = encode(&Request::new(id, command))?;
        self.outgoing
            .as_ref()
            .ok_or(Error::Unavailable)?
            .try_send(bytes)
            .map_err(|e| match e {
                TrySendError::Full(_) => Error::Busy,
                TrySendError::Disconnected(_) => Error::Unavailable,
            })?;
        self.sent = id;
        Ok(id)
    }

    /// None means the timeout elapsed. A command failure is a Frame::Error.
    /// A transport error ends the session. A timeout never resends a request.
    pub fn receive(&mut self, timeout: Duration) -> Result<Option<Frame>> {
        if self.failed {
            return Err(Error::Unavailable);
        }
        let result = match self.incoming.recv_timeout(timeout) {
            Ok(Ok(Some(frame))) => {
                match &frame {
                    Frame::Response { id, .. } | Frame::Error { id, .. }
                        if *id <= self.sent && self.answered.checked_add(1) == Some(*id) =>
                    {
                        self.answered = *id
                    }
                    Frame::Event { sequence, .. } if *sequence > self.sequence => {
                        self.sequence = *sequence
                    }
                    _ => {
                        self.failed = true;
                        return Err(Error::InvalidFrame);
                    }
                }
                Ok(Some(frame))
            }
            Ok(Err(e)) => Err(e),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            _ => Err(Error::Unavailable),
        };
        self.failed = result.is_err();
        result
    }

    /// Finish only after consuming all outstanding replies. On timeout the
    /// child is terminated by the fallback guard. The watcher handles recovery.
    pub fn shutdown(mut self, timeout: Duration) -> Result<()> {
        let end = deadline(timeout)?;
        let left = || end.saturating_duration_since(Instant::now());
        while self.pending() > 0 {
            self.receive(left())?.ok_or(Error::Timeout)?;
        }
        let id = self.enqueue(Command::Shutdown {})?;
        self.outgoing.take();
        while self.answered < id {
            match self.receive(left())?.ok_or(Error::Timeout)? {
                Frame::Event { .. }
                | Frame::Response {
                    result: Reply::Ok, ..
                } => (),
                Frame::Error { code, .. } => return Err(code),
                _ => return Err(Error::InvalidFrame),
            }
        }
        loop {
            match self.incoming.recv_timeout(left()) {
                Ok(Ok(None)) => break,
                Ok(Ok(Some(Frame::Event { .. }))) => (),
                Ok(Err(e)) => return Err(e),
                Err(RecvTimeoutError::Timeout) => return Err(Error::Timeout),
                _ => return Err(Error::InvalidFrame),
            }
        }
        self.process.wait(end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Event;

    fn mock_client() -> (Client, Receiver<Bytes>, SyncSender<Result<Option<Frame>>>) {
        #[cfg(windows)]
        let mut cmd = {
            let mut c = std::process::Command::new("cmd");
            c.args(["/C", "exit", "0"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = std::process::Command::new("true");
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (outgoing, out_rx) = mpsc::sync_channel::<Bytes>(MAX_OUTSTANDING as usize);
        let (in_tx, incoming) = mpsc::sync_channel::<Result<Option<Frame>>>(4);
        let client = Client {
            outgoing: Some(outgoing),
            incoming,
            process: Process(child),
            capabilities: Capabilities::default(),
            sent: 1,
            answered: 1,
            sequence: 0,
            failed: false,
        };
        (client, out_rx, in_tx)
    }

    #[test]
    fn enforces_max_outstanding_and_rejects_non_monotonic_event_sequence() {
        let (mut client, _out_rx, in_tx) = mock_client();
        for expected_id in 2..=(1 + MAX_OUTSTANDING) {
            assert_eq!(client.send(Command::Status {}), Ok(expected_id));
        }
        assert_eq!(client.pending(), MAX_OUTSTANDING);
        // 5th outstanding request must fail with Busy.
        assert_eq!(client.send(Command::Status {}), Err(Error::Busy));

        // Monotonic events succeed; duplicate/decreasing sequence terminates the session.
        in_tx
            .send(Ok(Some(Frame::Event {
                sequence: 5,
                event: Event::Catalog,
            })))
            .unwrap();
        assert!(matches!(
            client.receive(Duration::from_secs(1)),
            Ok(Some(Frame::Event { sequence: 5, .. }))
        ));
        in_tx
            .send(Ok(Some(Frame::Event {
                sequence: 5,
                event: Event::Catalog,
            })))
            .unwrap();
        assert_eq!(
            client.receive(Duration::from_secs(1)).err(),
            Some(Error::InvalidFrame)
        );
        // Session is marked failed after invalid sequence.
        assert_eq!(client.send(Command::Status {}), Err(Error::Unavailable));
    }
}
