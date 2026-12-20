//! Child process lifecycle, probes and telemetry.
#![forbid(unsafe_code)]

mod child;
mod probe;
mod telemetry;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use child::{ChildProcess, Kind};
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use throne_config::{Catalog, Plan, PortAllocator};
use throne_model::*;
use throne_net::Control;
use throne_sys::{ProcessGroup, RunDir, StateDir, checked_file, owns_listener};
use zeroize::Zeroizing;

pub use probe::{ProbePlan, prepare_probe};

#[derive(Default)]
struct Reservations(HashMap<u16, TcpListener>);

impl PortAllocator for Reservations {
    fn reserve(&mut self, preferred: u16) -> Result<u16> {
        let socket =
            TcpListener::bind((Ipv4Addr::LOCALHOST, preferred)).map_err(|_| Error::Conflict)?;
        let port = socket.local_addr().map_err(|_| Error::Io)?.port();
        if self.0.insert(port, socket).is_some() {
            return Err(Error::Conflict);
        }
        Ok(port)
    }
    fn secret(&self) -> Result<Secret> {
        let mut data = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *data).map_err(|_| Error::SecretProtection)?;
        Ok(Secret(URL_SAFE_NO_PAD.encode(data.as_slice())))
    }
}

/// Only a compiled, validated graph can be passed to either engine.
pub struct Prepared {
    plan: Plan,
    reservations: Reservations,
    assets: Vec<String>,
    needs_privileges: bool,
    aggregate: Option<Id>,
}
impl Prepared {
    pub fn new(
        catalog: &dyn Catalog,
        settings: &Settings,
        start: &Start,
        route: &Route,
    ) -> Result<Self> {
        let mut reservations = Reservations::default();
        let plan = throne_config::compile(catalog, &mut reservations, settings, start, route)?;
        let assets = route.rule_set.iter().map(|r| r.file.clone()).collect();
        // Aggregate counters include connections that start and finish between
        // snapshots. Only attribute them when all bytes belong to one profile.
        let aggregate = (route.default_outbound == Target::PROXY
            && route.rules.is_empty()
            && plan.profiles.len() == 1
            && plan.tags.get("proxy") == Some(&start.profile_id))
        .then_some(start.profile_id);
        Ok(Self {
            plan,
            reservations,
            assets,
            needs_privileges: start.tun || start.system_dns,
            aggregate,
        })
    }
    pub fn port(&self) -> Option<u16> {
        self.plan.mixed_port
    }
    pub fn profiles(&self) -> &HashSet<Id> {
        &self.plan.profiles
    }
}

#[derive(Clone)]
pub struct Engines {
    root: PathBuf,
    state: Option<StateDir>,
}

impl Engines {
    pub fn new(root: &Path) -> Result<Self> {
        if !root.is_absolute() {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            root: root.to_owned(),
            state: None,
        })
    }

    pub fn with_state(mut self, state: StateDir) -> Self {
        self.state = Some(state);
        self
    }

    fn isolate(&self, config: &mut serde_json::Value) -> Result<Vec<RunDir>> {
        let mut sessions = Vec::new();
        if let Some(endpoints) = config.get_mut("endpoints").and_then(|v| v.as_array_mut()) {
            for ep in endpoints.iter_mut().filter(|v| v["type"] == "tailscale") {
                let session = self.state.as_ref().ok_or(Error::Unavailable)?.session()?;
                ep["state_directory"] = session
                    .path()
                    .to_str()
                    .ok_or(Error::PermissionDenied)?
                    .into();
                sessions.push(session);
            }
        }
        Ok(sessions)
    }

    fn executable(&self, kind: Kind) -> Result<PathBuf> {
        let path = self
            .root
            .join(format!("{}{}", kind.name(), std::env::consts::EXE_SUFFIX));
        checked_file(&path).map_err(|e| {
            if e == Error::NotFound || !self.root.is_dir() {
                Error::EngineMissing
            } else {
                e
            }
        })?;
        Ok(path)
    }

    pub fn capabilities(&self) -> Capabilities {
        Capabilities {
            sing_box: self.executable(Kind::Sing).is_ok(),
            xray: self.executable(Kind::Xray).is_ok(),
            system_proxy: throne_sys::proxy_supported(),
            system_dns: throne_sys::dns_supported(),
            privileged: throne_sys::privileged(),
            protected_storage: cfg!(windows),
            default_interface: throne_sys::default_interface(),
        }
    }

    fn preflight(&self, p: &Prepared) -> Result<()> {
        self.executable(Kind::Sing)?;
        if !p.plan.xray.is_empty() {
            self.executable(Kind::Xray)?;
        }
        for asset in &p.assets {
            let file = self.root.join("rules").join(asset);
            checked_file(&file)?;
            let size = file.metadata().map_err(|_| Error::Io)?.len();
            if size == 0 || size > 64 * 1024 * 1024 {
                return Err(Error::LimitExceeded);
            }
        }
        Ok(())
    }

    pub fn check(&self, p: &Prepared, cancel: &AtomicBool) -> Result<()> {
        self.preflight(p)?;
        let mut sing = std::borrow::Cow::Borrowed(&p.plan.sing);
        let _sessions = if sing["endpoints"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v["type"] == "tailscale"))
        {
            self.isolate(sing.to_mut())?
        } else {
            Vec::new()
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        let job = ProcessGroup::new()?;
        for (kind, json) in p
            .plan
            .xray
            .iter()
            .map(|x| (Kind::Xray, x))
            .chain([(Kind::Sing, sing.as_ref())])
        {
            let mut child = ChildProcess::spawn(&self.executable(kind)?, kind, true, &job)?;
            child.send_config(json, deadline, cancel)?;
            child.check_exit(deadline, cancel)?;
        }
        Ok(())
    }

    pub fn start(&self, mut p: Prepared, cancel: &AtomicBool) -> Result<Running> {
        if p.needs_privileges && !throne_sys::privileged() {
            return Err(Error::PermissionDenied);
        }
        self.preflight(&p)?;
        let sessions = self.isolate(&mut p.plan.sing)?;
        let deadline = Instant::now() + Duration::from_secs(15);
        let job = ProcessGroup::new()?;
        let mut children = Vec::with_capacity(p.plan.xray.len() + 1);
        for config in &p.plan.xray {
            let mut endpoints = Vec::new();
            for inbound in config["inbounds"].as_array().ok_or(Error::Internal)? {
                let port = u16::try_from(inbound["port"].as_u64().ok_or(Error::Internal)?)
                    .map_err(|_| Error::Internal)?;
                endpoints.push((SocketAddr::from((Ipv4Addr::LOCALHOST, port)), false));
            }
            if endpoints.is_empty() {
                return Err(Error::Internal);
            }
            let mut child =
                ChildProcess::spawn(&self.executable(Kind::Xray)?, Kind::Xray, false, &job)?;
            for (endpoint, _) in &endpoints {
                p.reservations
                    .0
                    .remove(&endpoint.port())
                    .ok_or(Error::Internal)?;
            }
            child.send_config(config, deadline, cancel)?;
            child.ready(&endpoints, deadline, cancel)?;
            children.push(child);
        }
        let mut endpoints = vec![(
            SocketAddr::from((Ipv4Addr::LOCALHOST, p.plan.controller)),
            false,
        )];
        for inbound in p.plan.sing["inbounds"].as_array().ok_or(Error::Internal)? {
            if inbound["type"] == "tun" {
                continue;
            }
            let port = u16::try_from(inbound["listen_port"].as_u64().ok_or(Error::Internal)?)
                .map_err(|_| Error::Internal)?;
            let socket = if inbound["listen"] == "::1" {
                SocketAddr::from((Ipv6Addr::LOCALHOST, port))
            } else {
                SocketAddr::from((Ipv4Addr::LOCALHOST, port))
            };
            endpoints.push((socket, false));
            if inbound["type"] == "direct" {
                endpoints.push((socket, true));
            }
        }
        let mut sing = ChildProcess::spawn(&self.executable(Kind::Sing)?, Kind::Sing, false, &job)?;
        drop(p.reservations);
        sing.send_config(&p.plan.sing, deadline, cancel)?;
        sing.ready(&endpoints, deadline, cancel)?;
        let control = Control::new(p.plan.controller, p.plan.bearer)?;
        while !control.ready() {
            sing.ensure_running()?;
            pause(deadline, cancel)?;
        }
        children.push(sing);
        let mut running = Running {
            children,
            _job: job,
            _sessions: sessions,
            control,
            controller: p.plan.controller,
            port: p.plan.mixed_port,
            profiles: p.plan.profiles,
            selector: p.plan.selector,
            selector_members: p.plan.selector_members,
            tracker: telemetry::Tracker::new(p.plan.tags, p.aggregate),
        };
        running.ensure_running()?;
        Ok(running)
    }
}

fn pause(deadline: Instant, cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(Error::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(Error::Timeout);
    }
    std::thread::sleep(Duration::from_millis(15));
    Ok(())
}

/// Dropping this value kills and reaps all members, even on a partial startup.
pub struct Running {
    children: Vec<ChildProcess>,
    _job: ProcessGroup,
    _sessions: Vec<RunDir>,
    control: Control,
    controller: u16,
    port: Option<u16>,
    profiles: HashSet<Id>,
    selector: Option<String>,
    selector_members: Vec<Id>,
    tracker: telemetry::Tracker,
}
impl Running {
    pub fn process_count(&self) -> usize {
        self.children.len()
    }
    pub fn port(&self) -> Option<u16> {
        self.port
    }
    pub fn profiles(&self) -> &HashSet<Id> {
        &self.profiles
    }
    pub fn ensure_running(&mut self) -> Result<()> {
        for child in &mut self.children {
            child.ensure_running()?;
        }
        Ok(())
    }
    fn authenticated(&mut self) -> Result<&Control> {
        self.ensure_running()?;
        let sing = self.children.last().ok_or(Error::EngineExited)?;
        if !owns_listener(
            sing.id(),
            (Ipv4Addr::LOCALHOST, self.controller).into(),
            false,
        )? {
            return Err(Error::EngineExited);
        }
        Ok(&self.control)
    }
    pub fn selector(&mut self) -> Result<Selection> {
        let tag = self.selector.clone().ok_or(Error::Unsupported)?;
        self.authenticated()?.selector(&tag)
    }
    pub fn select(&mut self, id: Id) -> Result<()> {
        let tag = self.selector.clone().ok_or(Error::Unsupported)?;
        self.authenticated()?.select(&tag, id)
    }
    pub fn selector_members(&self) -> &[Id] {
        &self.selector_members
    }

    pub fn recheck(&mut self, url: &str, timeout: u32) -> Result<Vec<(Id, u32)>> {
        self.prepare_recheck(url, timeout)?.run()
    }

    pub fn prepare_recheck(&mut self, url: &str, timeout: u32) -> Result<Recheck> {
        if self.selector.is_none() {
            return Err(Error::Unsupported);
        }
        remote_url(url)?;
        let control = self.authenticated()?.clone();
        Ok(Recheck {
            control,
            pid: self.children.last().ok_or(Error::EngineExited)?.id(),
            port: self.controller,
            url: Secret(url.into()),
            timeout,
            members: self.selector_members.clone(),
        })
    }
    pub fn sample(&mut self) -> Result<Vec<(Subject, Bytes)>> {
        let data = self.authenticated()?.connections()?;
        self.tracker.update(data)
    }
    pub fn stats(&self) -> Stats {
        self.tracker.stats.clone()
    }
    pub fn connections(&self, offset: u32, limit: u16) -> Result<Vec<Connection>> {
        self.tracker.page(offset, limit)
    }
}

pub struct Recheck {
    control: Control,
    pid: u32,
    port: u16,
    url: Secret,
    timeout: u32,
    members: Vec<Id>,
}

impl Recheck {
    pub fn run(self) -> Result<Vec<(Id, u32)>> {
        if !owns_listener(self.pid, (Ipv4Addr::LOCALHOST, self.port).into(), false)? {
            return Err(Error::EngineExited);
        }
        let values = self.control.recheck(&self.url.0, self.timeout)?;
        let ids: HashSet<Id> = self.members.into_iter().collect();
        if values.iter().any(|(id, _)| !ids.contains(id)) {
            return Err(Error::Network);
        }
        Ok(values)
    }
}
