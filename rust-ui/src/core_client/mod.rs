//! The sole dependency boundary with the core. The UI never owns a transport,
//! starts an engine, touches Windows proxy settings, or opens a control port.
pub use throne_ipc::{
    Command, Event, ExportFormat, Frame, Level as WireLevel, Log, Preview, Reply, Request, Source,
    Topic, VERSION, model as dto,
};

use crate::validation::{Checked, Issue};
use std::{path::PathBuf, sync::Arc};
use tokio::sync::mpsc;

mod demo_data;
pub mod ipc;
pub mod mock;

#[derive(Clone)]
pub enum Backend {
    Mock {
        empty: bool,
    },
    Process {
        executable: PathBuf,
        data_dir: Option<PathBuf>,
        engine_dir: Option<PathBuf>,
    },
}

impl Backend {
    pub fn demo(&self) -> bool {
        matches!(self, Self::Mock { .. })
    }

    pub fn open(&self, wake: impl Fn() + Send + Sync + 'static) -> Checked<Client> {
        let (mut client, worker) = channel(wake);
        match self {
            Self::Mock { empty } => mock::spawn(worker, *empty)?,
            Self::Process {
                executable,
                data_dir,
                engine_dir,
            } => {
                client.owner = Some(ipc::spawn(
                    worker,
                    executable,
                    data_dir.as_deref(),
                    engine_dir.as_deref(),
                )?);
            }
        }
        Ok(client)
    }
}

/// Commands are queued without blocking. Both asynchronous consumers and the
/// native event loop can consume responses and unsolicited events.
pub trait CoreClient {
    fn submit(&self, request: Request) -> Checked<()>;
    fn poll(&mut self) -> Checked<Option<Frame>>;
    fn receive(&mut self) -> impl Future<Output = Checked<Frame>> + Send;
}

pub struct Client {
    owner: Option<ipc::Owner>,
    requests: mpsc::Sender<Request>,
    frames: mpsc::Receiver<Checked<Frame>>,
}

impl CoreClient for Client {
    fn submit(&self, request: Request) -> Checked<()> {
        self.requests.try_send(request).map_err(|e| match e {
            mpsc::error::TrySendError::Closed(_) => Issue::Offline,
            mpsc::error::TrySendError::Full(_) => Issue::Busy,
        })
    }

    fn poll(&mut self) -> Checked<Option<Frame>> {
        match self.frames.try_recv() {
            Ok(frame) => frame.map(Some),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => Err(Issue::Offline),
        }
    }

    async fn receive(&mut self) -> Checked<Frame> {
        self.frames.recv().await.ok_or(Issue::Offline)?
    }
}

pub(super) struct Worker {
    requests: mpsc::Receiver<Request>,
    output: Output,
}

#[derive(Clone)]
pub(super) struct Output {
    frames: mpsc::Sender<Checked<Frame>>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

impl Output {
    fn send(&self, value: Checked<Frame>) -> bool {
        if self.frames.blocking_send(value).is_err() {
            return false;
        }
        (self.wake)();
        true
    }
}

fn channel(wake: impl Fn() + Send + Sync + 'static) -> (Client, Worker) {
    let (tasks, requests) = mpsc::channel(32);
    let (frames, replies) = mpsc::channel(128);
    let output = Output {
        frames,
        wake: Arc::new(wake),
    };
    (
        Client {
            owner: None,
            requests: tasks,
            frames: replies,
        },
        Worker { requests, output },
    )
}

impl From<dto::Error> for Issue {
    fn from(error: dto::Error) -> Self {
        use dto::Error::*;
        match error {
            InvalidFrame | VersionMismatch | HandshakeRequired => Self::Protocol,
            InvalidUrl | InvalidSubscription => Self::Url,
            InvalidProfile | InvalidConfig | InvalidInput => Self::InvalidProfile,
            InvalidRoute => Self::InvalidRoute,
            LimitExceeded => Self::TooLarge,
            Conflict => Self::Conflict,
            NotFound => Self::Missing,
            Busy => Self::Busy,
            PermissionDenied => Self::Permission,
            Unsupported | Unavailable => Self::Unsupported,
            Storage | Io | SecretProtection | Internal => Self::Storage,
            Network => Self::Network,
            Timeout => Self::Timeout,
            Cancelled => Self::Cancelled,
            EngineMissing => Self::EngineMissing,
            EngineRejected | EngineExited => Self::EngineStopped,
            RecoveryRequired => Self::Recovery,
        }
    }
}
