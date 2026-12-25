//! Single-owner coordinator for the Throne desktop client.
#![forbid(unsafe_code)]

mod backups;
mod commands;
mod jobs;
mod server;
mod watch;

pub use backups::{backup, restore};
pub use server::serve;
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use throne_engine::{Engines, Prepared, Running};
use throne_ipc::{self as ipc, Event, Frame, Level, Log, Reply, Request, Topic};
use throne_model::*;
use throne_net::capture::Bridge;
use throne_storage::Store;
use throne_sys::{Network, StateDir};
use watch::Watch;
pub use watch::observe;

struct Active {
    engine: Running,
    start: Start,
    started: i64,
    interface: Option<u32>,
    failed_samples: u8,
}

/// Only the event loop mutates this state. Workers receive immutable snapshots
/// and cancellation flags. They have no access to SQLite or OS proxy settings.
pub struct Service {
    db: Store,
    dir: StateDir,
    settings: Settings,
    engines: Engines,
    active: Option<Active>,
    network: Network,
    watch: Option<Watch>,
    traffic: HashMap<Subject, Bytes>,
    bucket: i64,
    session: ipc::Session,
    topics: Vec<Topic>,
    seq: u64,
    pending: Vec<Event>,
    jobs: jobs::Jobs,
    capture: Option<Bridge>,
    sample_at: Instant,
    maintain_at: Instant,
    refresh_at: Instant,
    hello: bool,
    closing: bool,
    disconnected: Arc<AtomicBool>,
}

impl Service {
    pub fn open(dir: StateDir, engines: Engines) -> Result<Self> {
        let engines = engines.with_state(dir.clone());
        let mut network = Network::new(dir.clone());
        // A corrupt journal must not make the profile editor inaccessible.
        // Status reports it and all new starts are blocked until recovery.
        if network.pending() {
            let _ = network.recover();
        }
        let db = Store::open(&dir.database(), dir.vault())?;
        db.defaults()?;
        let settings = db.settings()?;
        let clock = Instant::now();
        Ok(Self {
            db,
            dir,
            settings,
            engines,
            active: None,
            network,
            watch: None,
            traffic: HashMap::new(),
            bucket: now() / 60,
            session: ipc::Session::default(),
            topics: Vec::new(),
            seq: 0,
            pending: Vec::new(),
            jobs: jobs::Jobs::default(),
            capture: None,
            sample_at: clock,
            maintain_at: clock + Duration::from_secs(10),
            refresh_at: clock + Duration::from_secs(2),
            hello: false,
            closing: false,
            disconnected: Arc::default(),
        })
    }

    pub fn request(&mut self, req: Request) -> Frame {
        let id = req.id;
        let result = self
            .session
            .accept(&req)
            .and_then(|()| self.dispatch(req.command));
        match result {
            Ok(result) => Frame::Response { id, result },
            Err(code) => Frame::Error { id, code },
        }
    }

    pub fn events(&mut self) -> Vec<Frame> {
        let mut frames = Vec::with_capacity(self.pending.len());
        for event in std::mem::take(&mut self.pending) {
            self.seq = self.seq.saturating_add(1);
            frames.push(Frame::Event {
                sequence: self.seq,
                event,
            });
        }
        frames
    }
    pub(crate) fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.pending)
    }
    fn emit(&mut self, event: Event) {
        if self.topics.contains(&event.topic()) {
            self.pending.push(event);
        }
    }
    fn log(&mut self, level: Level, message: Log, code: Option<Error>) {
        self.emit(Event::Log {
            at: now(),
            level,
            message,
            code,
        });
    }
    fn status(&self) -> Runtime {
        let mut state = Runtime {
            recovery_pending: self.active.is_none() && self.network.pending(),
            ..Runtime::default()
        };
        if let Some(a) = &self.active {
            state.profile_id = Some(a.start.profile_id);
            state.route_id = a.start.route_id;
            state.system_dns = a.start.system_dns;
            state.system_proxy = a.start.system_proxy;
            state.tun = a.start.tun;
            state.mixed_port = a.engine.port();
            state.started_at = Some(a.started);
        }
        state
    }

    fn active_route(&self) -> Option<Id> {
        self.active.as_ref().and_then(|a| a.start.route_id)
    }
    fn protected(&self) -> HashSet<Id> {
        let mut ids = self
            .active
            .as_ref()
            .map(|a| a.engine.profiles().clone())
            .unwrap_or_default();
        self.jobs.protect_tests(&mut ids);
        ids
    }

    fn prepare(&self, start: &Start) -> Result<Prepared> {
        let route = match start.route_id {
            Some(id) => self.db.get_route(id)?,
            None => Route {
                name: "Default".into(),
                ..Route::default()
            },
        };
        Prepared::new(&self.db, &self.settings, start, &route)
    }

    fn start(&mut self, start: Start) -> Result<Reply> {
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        if self.network.pending() {
            return Err(Error::RecoveryRequired);
        }
        if let Some(id) = start.route_id {
            self.jobs.available(true, id)?;
        }
        let plan = self.prepare(&start)?;
        let settings = self.network.plan(&start, &self.settings, plan.port())?;
        let interface = start
            .system_dns
            .then(throne_sys::default_interface)
            .flatten();
        let mut engine = self.engines.start(plan, &self.disconnected)?;
        if let Some(settings) = settings {
            let watch = Watch::arm(self.dir.base())?;
            self.watch = Some(watch);
            let result = engine
                .ensure_running()
                .and_then(|()| self.network.apply(settings));
            if let Err(e) = result {
                if !self.network.pending() {
                    self.disarm();
                }
                self.emit(Event::State(self.status()));
                return Err(e);
            }
        }
        if !engine.selector_members().is_empty()
            && let Err(e) = self
                .db
                .selector_built(start.profile_id, engine.selector_members())
        {
            self.log(Level::Warn, Log::Storage, Some(e));
        }
        self.active = Some(Active {
            engine,
            start,
            started: now(),
            interface,
            failed_samples: 0,
        });
        self.sample_at = Instant::now() + Duration::from_secs(1);
        let state = self.status();
        self.log(Level::Info, Log::Started, None);
        self.emit(Event::State(state.clone()));
        Ok(Reply::Status(state))
    }

    fn disarm(&mut self) {
        if let Some(w) = self.watch.take() {
            w.disarm();
        }
    }
    fn recover(&mut self) -> Result<()> {
        let recovery = self.network.recover()?;
        self.disarm();
        if recovery.restored + recovery.preserved != 0 {
            let changed = recovery.preserved != 0;
            self.log(
                if changed { Level::Warn } else { Level::Info },
                Log::Recovery,
                changed.then_some(Error::Conflict),
            );
        }
        Ok(())
    }
    fn stop(&mut self) -> Result<()> {
        self.jobs.stop_recheck();
        let was_active = self.active.is_some();
        if was_active && self.settings.stats {
            let _ = self.sample();
        }
        let result = self.recover();
        self.active = None;
        let flush = self.flush();
        if was_active {
            self.log(Level::Info, Log::Stopped, None);
            self.emit(Event::State(self.status()));
        }
        result.and(flush)
    }
    fn flush(&mut self) -> Result<()> {
        if !self.traffic.is_empty() {
            let values = self
                .traffic
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect::<Vec<_>>();
            self.db.record(self.bucket * 60, &values)?;
            self.traffic.clear();
        }
        self.bucket = now() / 60;
        Ok(())
    }
    fn sample(&mut self) -> Result<()> {
        if now() / 60 != self.bucket {
            self.flush()?;
        }
        let active = self.active.as_mut().ok_or(Error::Unavailable)?;
        let delta = active.engine.sample()?;
        for (subject, bytes) in delta {
            if self.traffic.len() >= 16384 && !self.traffic.contains_key(&subject) {
                return Err(Error::LimitExceeded);
            }
            self.traffic.entry(subject).or_default().add_bytes(bytes);
        }
        self.emit(Event::Stats(
            self.active
                .as_ref()
                .ok_or(Error::Unavailable)?
                .engine
                .stats(),
        ));
        Ok(())
    }

    fn monitor(&mut self) {
        if self.active.is_none() {
            return;
        }
        if self.watch.as_mut().is_some_and(|w| !w.alive()) {
            self.log(Level::Error, Log::Monitoring, Some(Error::Unavailable));
            let _ = self.stop();
            return;
        }
        let Some(active) = self.active.as_mut() else {
            return;
        };
        if let Err(e) = active.engine.ensure_running() {
            self.log(Level::Error, Log::EngineFailure, Some(e));
            if let Err(e) = self.stop() {
                self.log(Level::Error, Log::Recovery, Some(e));
            }
            return;
        }
        if active.start.system_dns
            && !active.start.tun
            && active.interface != throne_sys::default_interface()
        {
            let start = active.start.clone();
            if let Err(e) = self.stop().and_then(|()| self.start(start)) {
                self.log(Level::Error, Log::Recovery, Some(e));
            }
            return;
        }
        if self.settings.stats {
            let result = self.sample();
            if let Some(a) = self.active.as_mut() {
                if let Err(e) = result {
                    a.failed_samples = a.failed_samples.saturating_add(1);
                    if a.failed_samples == 1 {
                        self.log(Level::Warn, Log::Monitoring, Some(e));
                    }
                } else {
                    a.failed_samples = 0;
                }
            }
        }
    }

    pub fn tick(&mut self) {
        if !self.hello || self.closing {
            return;
        }
        let clock = Instant::now();
        if clock >= self.sample_at {
            self.sample_at = clock + Duration::from_secs(1);
            self.monitor();
        }
        if clock >= self.maintain_at {
            self.maintain_at = clock + Duration::from_secs(600);
            if let Err(e) = self.db.maintain(now(), self.settings.retention_days) {
                self.log(Level::Warn, Log::Storage, Some(e));
            }
        }
        if clock >= self.refresh_at {
            self.refresh_at = clock + Duration::from_secs(30);
            if let Err(e) = self
                .jobs
                .automatic(&self.db, &self.settings, self.active_route())
            {
                self.log(Level::Warn, Log::Refresh, Some(e));
            }
        }
        if self.jobs.busy() {
            let none = HashSet::new();
            let active = self.active.as_ref().map_or(&none, |a| a.engine.profiles());
            let events = self
                .jobs
                .poll(&self.db, &self.engines, active, self.active_route());
            for event in events {
                self.emit(event);
            }
        }
        if let Some(bridge) = &self.capture {
            match bridge.inbox.try_recv() {
                Ok(capture) => {
                    self.capture = None;
                    self.emit(Event::Capture(capture));
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.capture = None;
                    self.log(Level::Warn, Log::Capture, Some(Error::Timeout));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => (),
            }
        }
    }
    fn delay(&self) -> Duration {
        let idle = if self.jobs.busy() {
            Duration::from_millis(50)
        } else if self.capture.is_some() {
            Duration::from_millis(200)
        } else {
            Duration::from_secs(30)
        };
        if !self.hello {
            return idle;
        }
        let clock = Instant::now();
        let deadline = self.maintain_at.min(self.refresh_at);
        let deadline = if self.active.is_some() {
            deadline.min(self.sample_at)
        } else {
            deadline
        };
        idle.min(deadline.saturating_duration_since(clock))
    }
    fn shutdown(&mut self) -> Result<()> {
        if self.closing {
            return Ok(());
        }
        self.closing = true;
        let result = self.stop();
        self.capture = None;
        self.jobs.shutdown();
        result.and(self.db.checkpoint())
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
