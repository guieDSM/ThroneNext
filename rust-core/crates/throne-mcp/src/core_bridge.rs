//! Lazy IPC v1 connection manager to `throne-core` with bounded redacted log ring.

use crate::redact::redact_string;
use serde::Serialize;
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    time::Duration,
};
use throne_ipc::{Client, Command, Event, Frame, Level, Log, Reply, Topic};
use throne_model::{Capabilities, Error, Runtime, Stats, TestResult, host_path};

const MAX_LOG_RING: usize = 500;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Serialize)]
pub struct LogEntry {
    pub at: i64,
    pub level: Level,
    pub message: Log,
    pub code: Option<Error>,
    pub summary: String,
}

#[derive(Clone, Debug)]
pub struct CoreConfig {
    pub core_exe: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub engine_dir: Option<PathBuf>,
}

#[derive(Debug)]
pub struct BridgeError {
    pub code: &'static str,
    pub message: String,
    pub hint: Option<String>,
}

impl BridgeError {
    pub fn from_core(err: Error, data_dir: Option<&Path>) -> Self {
        match err {
            Error::Busy => Self {
                code: "busy",
                message: "throne-core data directory is locked by another running process (owner.lock).".into(),
                hint: Some(format!(
                    "Close the desktop ThroneNext app before mutating core state, or launch throne-mcp with a dedicated --data-dir (current: {}). Theme and UI appearance tools work live without connecting to throne-core.",
                    data_dir
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "default".into())
                )),
            },
            Error::EngineMissing => Self {
                code: "engine_missing",
                message: "Required proxy engine binary (sing-box or xray) was not found.".into(),
                hint: Some("Pass --engine-dir <ABSOLUTE_DIR> pointing to the engines folder containing sing-box and xray.".into()),
            },
            Error::RecoveryRequired => Self {
                code: "recovery_required",
                message: "Pending system proxy/DNS recovery journal blocks starting a new session.".into(),
                hint: Some("Inspect status_get or run `throne-core recover` to restore network settings cleanly.".into()),
            },
            other => Self {
                code: "core_error",
                message: format!("throne-core returned error: {other:?}"),
                hint: None,
            },
        }
    }

    pub fn missing_core() -> Self {
        Self {
            code: "core_unavailable",
            message: "throne-core executable was not found.".into(),
            hint: Some(
                "Pass --core <ABSOLUTE_PATH> to throne-core (or place throne-mcp next to throne-core). Theme and UI preference tools remain available offline."
                    .into(),
            ),
        }
    }
}

pub struct CoreBridge {
    config: CoreConfig,
    client: Option<Client>,
    logs: VecDeque<LogEntry>,
    last_state: Option<Runtime>,
    last_stats: Option<Stats>,
}

impl CoreBridge {
    pub fn new(config: CoreConfig) -> Self {
        Self {
            config,
            client: None,
            logs: VecDeque::with_capacity(64),
            last_state: None,
            last_stats: None,
        }
    }

    pub fn config(&self) -> &CoreConfig {
        &self.config
    }

    pub fn is_connected(&self) -> bool {
        self.client.is_some()
    }

    pub fn capabilities(&self) -> Option<Capabilities> {
        self.client.as_ref().map(|c| c.capabilities().clone())
    }

    pub fn recent_logs(
        &self,
        limit: usize,
        level: Option<&str>,
        query: Option<&str>,
    ) -> Vec<LogEntry> {
        let limit = limit.clamp(1, MAX_LOG_RING);
        let q = query.map(str::to_ascii_lowercase);
        let lvl = level.map(str::to_ascii_lowercase);
        let filtered: Vec<LogEntry> = self
            .logs
            .iter()
            .filter(|entry| {
                if let Some(ref want_lvl) = lvl {
                    let actual = match entry.level {
                        Level::Info => "info",
                        Level::Warn => "warn",
                        Level::Error => "error",
                    };
                    if actual != want_lvl {
                        return false;
                    }
                }
                if let Some(ref needle) = q {
                    let hay = entry.summary.to_ascii_lowercase();
                    if !hay.contains(needle) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        let skip = filtered.len().saturating_sub(limit);
        filtered.into_iter().skip(skip).collect()
    }

    fn record_event(&mut self, event: Event) {
        match event {
            Event::State(rt) => self.last_state = Some(rt),
            Event::Stats(st) => self.last_stats = Some(st),
            Event::Log {
                at,
                level,
                message,
                code,
            } => {
                let raw_summary = match code {
                    Some(c) => format!("{message:?} ({c:?})"),
                    None => format!("{message:?}"),
                };
                if self.logs.len() >= MAX_LOG_RING {
                    self.logs.pop_front();
                }
                self.logs.push_back(LogEntry {
                    at,
                    level,
                    message,
                    code,
                    summary: redact_string(&raw_summary),
                });
            }
            _ => {}
        }
    }

    fn ensure_connected(&mut self) -> Result<&mut Client, BridgeError> {
        if self.client.is_none() {
            let exe = self
                .config
                .core_exe
                .as_deref()
                .ok_or_else(BridgeError::missing_core)?;
            let client = Client::connect(
                exe,
                self.config.data_dir.as_deref(),
                self.config.engine_dir.as_deref(),
                CONNECT_TIMEOUT,
            )
            .map_err(|e| BridgeError::from_core(e, self.config.data_dir.as_deref()))?;
            self.client = Some(client);
            // Subscribe to live core events so logs_tail and status snapshots stay fresh.
            let _ = self.call(Command::Subscribe {
                topics: vec![
                    Topic::State,
                    Topic::Log,
                    Topic::Stats,
                    Topic::Jobs,
                    Topic::Catalog,
                ],
            });
        }
        self.client.as_mut().ok_or_else(BridgeError::missing_core)
    }

    pub fn drain_events(&mut self) {
        let Some(client) = self.client.as_mut() else {
            return;
        };
        let mut collected = Vec::new();
        for _ in 0..32 {
            match client.receive(Duration::from_millis(1)) {
                Ok(Some(Frame::Event { event, .. })) => collected.push(event),
                Ok(None) => break,
                _ => {
                    self.client = None;
                    break;
                }
            }
        }
        for ev in collected {
            self.record_event(ev);
        }
    }

    pub fn call(&mut self, command: Command) -> Result<Reply, BridgeError> {
        let data_dir = self.config.data_dir.clone();
        let id = {
            let client = self.ensure_connected()?;
            match client.send(command) {
                Ok(id) => id,
                Err(e) => {
                    if matches!(e, Error::Unavailable | Error::Io | Error::InvalidFrame) {
                        self.client = None;
                    }
                    return Err(BridgeError::from_core(e, data_dir.as_deref()));
                }
            }
        };

        let deadline = std::time::Instant::now() + CALL_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(BridgeError::from_core(Error::Timeout, data_dir.as_deref()));
            }
            let frame = {
                let Some(client) = self.client.as_mut() else {
                    return Err(BridgeError::from_core(
                        Error::Unavailable,
                        data_dir.as_deref(),
                    ));
                };
                client.receive(remaining)
            };
            match frame {
                Ok(Some(Frame::Response { id: rid, result })) if rid == id => return Ok(result),
                Ok(Some(Frame::Error { id: rid, code })) if rid == id => {
                    return Err(BridgeError::from_core(code, data_dir.as_deref()));
                }
                Ok(Some(Frame::Event { event, .. })) => {
                    self.record_event(event);
                }
                Ok(None) => {
                    return Err(BridgeError::from_core(Error::Timeout, data_dir.as_deref()));
                }
                Ok(Some(_)) => {
                    self.client = None;
                    return Err(BridgeError::from_core(
                        Error::InvalidFrame,
                        data_dir.as_deref(),
                    ));
                }
                Err(e) => {
                    self.client = None;
                    return Err(BridgeError::from_core(e, data_dir.as_deref()));
                }
            }
        }
    }

    /// Wait for a background job (`Test`) to emit `Event::Test` and `Event::Finished`.
    pub fn wait_test_job(
        &mut self,
        job_id: u64,
        timeout: Duration,
    ) -> Result<(Vec<TestResult>, Option<Error>), BridgeError> {
        let data_dir = self.config.data_dir.clone();
        let deadline = std::time::Instant::now() + timeout;
        let mut results = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(BridgeError::from_core(Error::Timeout, data_dir.as_deref()));
            }
            let frame = {
                let Some(client) = self.client.as_mut() else {
                    return Err(BridgeError::from_core(
                        Error::Unavailable,
                        data_dir.as_deref(),
                    ));
                };
                client.receive(remaining)
            };
            match frame {
                Ok(Some(Frame::Event { event, .. })) => match event {
                    Event::Test {
                        job_id: jid,
                        result,
                    } if jid == job_id => results.push(result),
                    Event::Finished {
                        job_id: jid, error, ..
                    } if jid == job_id => return Ok((results, error)),
                    other => self.record_event(other),
                },
                Ok(None) => {
                    return Err(BridgeError::from_core(Error::Timeout, data_dir.as_deref()));
                }
                Ok(Some(_)) => {
                    self.client = None;
                    return Err(BridgeError::from_core(
                        Error::InvalidFrame,
                        data_dir.as_deref(),
                    ));
                }
                Err(e) => {
                    self.client = None;
                    return Err(BridgeError::from_core(e, data_dir.as_deref()));
                }
            }
        }
    }

    pub fn shutdown(&mut self) {
        if let Some(client) = self.client.take() {
            let _ = client.shutdown(Duration::from_secs(5));
        }
    }
}

impl Drop for CoreBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Auto-discover `throne-core` beside the current `throne-mcp` executable.
pub fn discover_core_beside_self() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let candidate = exe.with_file_name(format!("throne-core{}", std::env::consts::EXE_SUFFIX));
    let native = host_path(&candidate).ok()?;
    let meta = std::fs::symlink_metadata(&native).ok()?;
    if meta.is_file() && !meta.file_type().is_symlink() {
        Some(native)
    } else {
        None
    }
}

/// Auto-discover `engines/` beside `core_exe`.
pub fn discover_engine_dir(core_exe: &Path) -> Option<PathBuf> {
    let candidate = core_exe.with_file_name("engines");
    let native = host_path(&candidate).ok()?;
    let meta = std::fs::symlink_metadata(&native).ok()?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        Some(native)
    } else {
        None
    }
}
