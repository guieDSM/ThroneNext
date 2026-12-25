//! A second process observes the daemon's pipe. EOF without an explicit
//! disarm means ownership may have outlived the daemon.
use std::{
    io::{Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use throne_model::{Error, Result};
use throne_sys::{Network, StateDir};

pub(crate) struct Watch(Child);

impl Watch {
    pub(crate) fn arm(base: &Path) -> Result<Self> {
        let exe = std::env::current_exe().map_err(|_| Error::Io)?;
        let mut cmd = Command::new(exe);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        let mut child = cmd
            .arg("watch")
            .arg("--data-dir")
            .arg(base)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::Unavailable)?;
        let mut stdout = child.stdout.take().ok_or(Error::Io)?;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let start = std::thread::Builder::new()
            .name("watch-ready".into())
            .spawn(move || {
                let mut ack = [0];
                if stdout.read_exact(&mut ack).is_ok() {
                    let _ = tx.send(ack);
                }
            });
        if start.is_err() || rx.recv_timeout(Duration::from_secs(4)).ok() != Some(*b"R") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Unavailable);
        }
        Ok(Self(child))
    }
    pub(crate) fn alive(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }
    pub(crate) fn disarm(mut self) {
        if let Some(mut input) = self.0.stdin.take() {
            let _ = input.write_all(b"X");
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            match self.0.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(_) => break,
            }
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Only the owner process holds the write end. On a hard exit the kernel
/// closes it and releases the file and network locks independently.
pub fn observe(base: &Path, input: &mut impl Read, output: &mut impl Write) -> Result<()> {
    output
        .write_all(b"R")
        .and_then(|_| output.flush())
        .map_err(|_| Error::Io)?;
    let mut disarm = [0];
    if input.read_exact(&mut disarm).is_ok() && disarm == *b"X" {
        return Ok(());
    }
    let start = Instant::now();
    loop {
        match StateDir::open(base).and_then(|dir| Network::new(dir).recover()) {
            Ok(_) => return Ok(()),
            Err(Error::Busy) if start.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(e) => return Err(e),
        }
    }
}
