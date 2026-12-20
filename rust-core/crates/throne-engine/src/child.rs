use crate::pause;
use std::{
    io::Write,
    net::SocketAddr,
    path::Path,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};
use throne_model::{Error, MAX_FRAME, Result};
use throne_sys::{ProcessGroup, configure_command};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Sing,
    Xray,
}
impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Sing => "sing-box",
            Self::Xray => "xray",
        }
    }
    fn args(self, check: bool) -> &'static [&'static str] {
        match (self, check) {
            (Self::Sing, true) => &["check", "-c", "stdin"],
            (Self::Sing, false) => &["run", "-c", "stdin"],
            (Self::Xray, true) => &["run", "-test", "-format", "json", "-c", "stdin:"],
            (Self::Xray, false) => &["run", "-format", "json", "-c", "stdin:"],
        }
    }
}

pub(crate) struct ChildProcess(Child);

impl ChildProcess {
    pub(crate) fn spawn(exe: &Path, kind: Kind, check: bool, job: &ProcessGroup) -> Result<Self> {
        let mut cmd = Command::new(exe);
        configure_command(&mut cmd);
        if check {
            cmd.env("GOMEMLIMIT", "384MiB");
        }
        cmd.args(kind.args(check))
            .current_dir(exe.parent().ok_or(Error::EngineMissing)?)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = Self(cmd.spawn().map_err(|_| Error::EngineMissing)?);
        // Do not release credentials or let the engine bind sockets before it
        // is in the kill-on-close group.
        job.attach(&child.0)?;
        Ok(child)
    }
    pub(crate) fn id(&self) -> u32 {
        self.0.id()
    }
    pub(crate) fn send_config(
        &mut self,
        config: &serde_json::Value,
        until: Instant,
        cancel: &AtomicBool,
    ) -> Result<()> {
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        let bytes = Zeroizing::new(serde_json::to_vec(config).map_err(|_| Error::InvalidConfig)?);
        if bytes.len() > MAX_FRAME {
            return Err(Error::LimitExceeded);
        }
        let mut stdin = self.0.stdin.take().ok_or(Error::Io)?;
        // Writing a document larger than a pipe may block if a broken engine
        // doesn't drain stdin. The owner can still kill the child on timeout.
        let writer = std::thread::Builder::new()
            .name("engine-config".into())
            .spawn(move || stdin.write_all(&bytes).map_err(|_| Error::EngineRejected))
            .map_err(|_| Error::Io)?;
        while !writer.is_finished() {
            pause(until, cancel)?;
        }
        writer.join().map_err(|_| Error::Io)?
    }
    pub(crate) fn check_exit(&mut self, until: Instant, cancel: &AtomicBool) -> Result<()> {
        loop {
            if let Some(status) = self.0.try_wait().map_err(|_| Error::Io)? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(Error::EngineRejected)
                };
            }
            pause(until, cancel)?;
        }
    }
    pub(crate) fn ensure_running(&mut self) -> Result<()> {
        if self.0.try_wait().map_err(|_| Error::Io)?.is_some() {
            Err(Error::EngineExited)
        } else {
            Ok(())
        }
    }
    pub(crate) fn ready(
        &mut self,
        endpoints: &[(SocketAddr, bool)],
        until: Instant,
        cancel: &AtomicBool,
    ) -> Result<()> {
        while !throne_sys::owns_listeners(self.id(), endpoints)? {
            self.ensure_running().map_err(|_| Error::EngineRejected)?;
            pause(until, cancel)?;
        }
        self.ensure_running()
    }
}
impl Drop for ChildProcess {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
