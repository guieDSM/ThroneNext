//! Runtime and catalog reducer. Every request has a purpose, but no pending
//! request retains a copy of a password, subscription or imported document.
use crate::{
    core_client::{Command, CoreClient, Event, Frame, Reply, Request, Topic, VERSION, dto::*},
    model::{Profile, Rate},
    validation::{Checked, Issue},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};

const PAGE: u16 = 128;
// Match the v1 SDK window. Queued requests keep their correlation IDs.
const MAX_PENDING: usize = 4;
// Safe aggregate ceiling across all groups (MAX_PROFILES is enforced per group).
const MAX_TOTAL_PROFILES: usize = 100_000;
const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Phase {
    #[default]
    Loading,
    Idle,
    Connecting,
    Online,
    Disconnecting,
    Recovering,
    Offline,
    Closing,
}

#[derive(Default)]
pub struct Link {
    pub phase: Phase,
    pub runtime: Runtime,
    pub desired: Start,
    pub selected: Option<Id>,
    next: Option<Start>,
}

impl Link {
    pub fn ready(&self) -> bool {
        matches!(self.phase, Phase::Online | Phase::Idle)
    }
    pub fn running(&self) -> bool {
        self.runtime.profile_id.is_some() && self.phase != Phase::Offline
    }
    pub fn current(&self) -> Option<Id> {
        self.runtime.profile_id.or(self.selected)
    }
    pub fn apply(&mut self, state: Runtime) {
        if let Some(id) = state.profile_id {
            self.selected = Some(id);
            self.desired = Start {
                profile_id: id,
                route_id: state.route_id,
                system_proxy: state.system_proxy,
                tun: state.tun,
                system_dns: state.system_dns,
            };
        }
        self.runtime = state;
        self.phase = if self.runtime.profile_id.is_some() {
            Phase::Online
        } else {
            Phase::Idle
        };
    }

    pub fn lost(&mut self) {
        self.phase = Phase::Offline;
        self.runtime = Runtime::default();
        self.next = None;
    }

    fn begin(&mut self, candidate: Start) -> Checked<(Command, Purpose)> {
        if !self.ready() {
            return Err(Issue::Busy);
        }
        if self.runtime.recovery_pending {
            return Err(Issue::Recovery);
        }
        self.next = Some(candidate.clone());
        if self.running() {
            self.phase = Phase::Disconnecting;
            Ok((Command::Stop {}, Purpose::Stop))
        } else {
            self.phase = Phase::Connecting;
            Ok((Command::Validate { start: candidate }, Purpose::Validate))
        }
    }

    fn stopped(&mut self, state: Runtime) -> Checked<Option<(Command, Purpose)>> {
        self.apply(state);
        if let Some(plan) = self.next.take() {
            if self.runtime.recovery_pending {
                return Err(Issue::Recovery);
            }
            if self.running() {
                return Err(Issue::Active);
            }
            self.begin(plan).map(Some)
        } else {
            Ok(None)
        }
    }
}

/// UI-owned replies carry a request token so dismissing an editor never opens
/// an older editor or applies an old preview to the new input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Hello,
    Subscribe,
    Status,
    Validate,
    Start,
    Stop,
    Pause,
    Recover,
    Shutdown,
    Groups(u64),
    Profiles(u64, Id, u32),
    Routes(u64),
    Settings,
    Stats,
    Connections(u32),
    History,
    Selection,
    Test,
    Refresh,
    Cancel,
    EditProfile(Id, bool),
    EditGroup(Id),
    ArchiveGroup(Id),
    Preview,
    PreviewRoute,
    PreviewSource(bool),
    LoadRoute(Id),
    Coverage(Id),
    Explain,
    ExportProfile,
    ExportRoute(bool),
    SaveProfile,
    SaveGroup,
    SaveSubscription,
    Prune,
    SaveRoute,
    AddSource,
    Mutate,
    SaveSettings,
    Capture,
    OtpList,
    OtpCode(Id),
    OtpMutation,
    Keys,
    Migration,
    Archive,
    RuleSets,
    AssetChoices,
    BindRoute(Id),
    Backups,
    Backup,
    Restore,
}

pub enum Effect {
    Reply(u64, Purpose, Reply),
    Failed(u64, Purpose, Issue),
    Event(Event),
    Changed,
    End,
}

#[derive(Default)]
struct Loading {
    generation: u64,
    profiles: Vec<Profile>,
    active_group: Option<Id>,
    group_count: usize,
    groups: VecDeque<Id>,
    waiting: bool,
}

#[derive(Default)]
pub struct Store {
    pub link: Link,
    pub capabilities: Capabilities,
    pub settings: Settings,
    pub groups: Vec<GroupInfo>,
    pub profiles: Arc<Vec<Profile>>,
    positions: HashMap<Id, usize>,
    pub favorites: BTreeSet<Id>,
    pub routes: Vec<RouteInfo>,
    pub stats: Stats,
    pub rates: VecDeque<Rate>,
    pub connections: Vec<Connection>,
    pub connection_version: u64,
    pub jobs: BTreeSet<u64>,
    pub test_results: BTreeMap<Id, TestResult>,
    pub issue: Option<Issue>,
    pub last_code: Option<Error>,
    pub effects: VecDeque<Effect>,
    pub catalog_version: u64,
    pub ready_settings: bool,
    pending: BTreeMap<u64, (Purpose, Instant)>,
    queue: VecDeque<(Request, Purpose)>,
    id: u64,
    sequence: u64,
    loading: Loading,
    staged_connections: Vec<Connection>,
    dirty: bool,
    exited: bool,
    shutdown_ack: Option<Instant>,
    paused_edit: Option<(Command, Purpose, Start)>,
    resume: Option<(u64, u64, Start)>,
}

impl Store {
    pub fn start(&mut self) {
        self.queue(Command::Hello {}, Purpose::Hello);
    }

    pub fn queue(&mut self, command: Command, purpose: Purpose) -> u64 {
        self.id += 1;
        self.queue
            .push_back((Request::new(self.id, command), purpose));
        self.id
    }

    pub fn pending(&self, purpose: Purpose) -> bool {
        self.pending.values().any(|(p, _)| *p == purpose)
            || self.queue.iter().any(|(_, p)| *p == purpose)
    }

    pub fn loading(&self) -> bool {
        self.loading.waiting
    }

    pub fn has_outgoing(&self) -> bool {
        if self.link.phase == Phase::Offline || self.exited {
            return false;
        }
        (!self.queue.is_empty() && self.can_submit())
            || (self.dirty && !self.loading.waiting && self.link.ready())
    }

    fn can_submit(&self) -> bool {
        self.pending.len() < MAX_PENDING
            && (self.link.phase != Phase::Closing || self.pending.is_empty())
    }

    pub fn profile(&self, id: Id) -> Option<&Profile> {
        self.positions.get(&id).and_then(|&i| self.profiles.get(i))
    }
    pub fn group(&self, id: Id) -> Option<&GroupInfo> {
        self.groups.iter().find(|g| g.id == id)
    }
    pub fn route(&self, id: Id) -> Option<&RouteInfo> {
        self.routes.iter().find(|r| r.id == id)
    }
    pub fn current(&self) -> Option<&Profile> {
        self.link.current().and_then(|id| self.profile(id))
    }

    pub fn connect(&mut self, mut plan: Start) -> Checked<()> {
        if !self.ready_settings {
            return Err(Issue::Busy);
        }
        crate::validation::listener(&self.settings, &plan)?;
        if self.profile(plan.profile_id).is_none() {
            return Err(Issue::Missing);
        }
        if plan.route_id.is_some_and(|id| self.route(id).is_none()) {
            return Err(Issue::Missing);
        }
        if plan.system_proxy && !self.capabilities.system_proxy
            || plan.system_dns && !self.capabilities.system_dns
        {
            return Err(Issue::Unsupported);
        }
        if plan.tun && !self.capabilities.privileged {
            return Err(Issue::Permission);
        }
        if plan.system_dns {
            crate::validation::system_dns(&self.settings.dns)?;
        }
        if !self.link.running() {
            self.link.selected = Some(plan.profile_id);
        }
        if plan.route_id.is_none() {
            plan.route_id = self.link.desired.route_id;
        }
        let (cmd, p) = self.link.begin(plan)?;
        self.queue(cmd, p);
        Ok(())
    }

    pub fn stop(&mut self) -> Checked<()> {
        if self.link.phase != Phase::Online {
            return Err(Issue::Busy);
        }
        self.link.next = None;
        self.link.phase = Phase::Disconnecting;
        self.queue(Command::Stop {}, Purpose::Stop);
        Ok(())
    }

    pub fn requires_pause(&self, op: &Command) -> bool {
        if !self.link.running() {
            return false;
        }
        let active = self.link.runtime.route_id;
        match op {
            Command::SetSettings { .. } => true,
            Command::SaveRoute { id: Some(id), .. } => Some(*id) == active,
            Command::Exceptions { route_ids, .. } => {
                active.is_some_and(|id| route_ids.contains(&id))
            }
            _ => false,
        }
    }

    /// Consent applies to one edit and one restore attempt. A failed stop
    /// never writes, and a lost session never replays the deferred command.
    pub fn pause_for_edit(&mut self, op: Command, purpose: Purpose) -> Checked<u64> {
        if self.link.phase != Phase::Online
            || !self.requires_pause(&op)
            || self.paused_edit.is_some()
            || self.resume.is_some()
        {
            return Err(Issue::Busy);
        }
        self.paused_edit = Some((op, purpose, self.link.desired.clone()));
        self.link.phase = Phase::Disconnecting;
        Ok(self.queue(Command::Stop {}, Purpose::Pause))
    }

    fn finish_edit(&mut self, id: u64) -> (u64, Option<Start>) {
        if self.resume.as_ref().is_some_and(|(edit, _, _)| *edit == id)
            && let Some((_, token, plan)) = self.resume.take()
        {
            return (token, Some(plan));
        }
        (id, None)
    }

    fn restore_connection(&mut self, plan: Option<Start>) {
        if let Some(plan) = plan
            && self.link.phase == Phase::Idle
        {
            match self.link.begin(plan) {
                Ok((op, p)) => {
                    self.queue(op, p);
                }
                Err(issue) => self.issue = Some(issue),
            }
        }
    }

    pub fn recover(&mut self) {
        if self.link.ready() && self.link.runtime.recovery_pending {
            self.link.phase = Phase::Recovering;
            self.queue(Command::Recover {}, Purpose::Recover);
        }
    }

    pub fn refresh(&mut self) {
        if !self.link.ready() {
            return;
        }
        if self.loading.waiting {
            self.dirty = true;
            return;
        }
        self.dirty = false;
        let gen_id = self.loading.generation + 1;
        self.loading = Loading {
            generation: gen_id,
            waiting: true,
            ..Loading::default()
        };
        self.queue(Command::Groups {}, Purpose::Groups(gen_id));
        self.queue(Command::Routes {}, Purpose::Routes(gen_id));
    }

    pub fn observe(&mut self, show_traffic: bool, show_connections: bool) {
        if self.link.phase != Phase::Online {
            return;
        }
        if show_traffic && self.settings.stats && !self.pending(Purpose::Stats) {
            self.queue(Command::Stats {}, Purpose::Stats);
        }
        if show_connections
            && self
                .pending
                .values()
                .all(|(p, _)| !matches!(p, Purpose::Connections(_)))
            && !self
                .queue
                .iter()
                .any(|(_, p)| matches!(p, Purpose::Connections(_)))
        {
            self.staged_connections.clear();
            self.queue(
                Command::Connections {
                    offset: 0,
                    limit: PAGE,
                },
                Purpose::Connections(0),
            );
        }
    }

    pub fn shutdown(&mut self) {
        self.paused_edit = None;
        self.resume = None;
        if self.link.phase == Phase::Offline {
            self.effects.push_back(Effect::End);
            return;
        }
        if self.link.phase != Phase::Closing {
            // Closing immediately after launch must still respect the v1 handshake.
            self.queue.retain(|(_, purpose)| *purpose == Purpose::Hello);
            self.link.phase = Phase::Closing;
            self.link.next = None;
            self.queue(Command::Shutdown {}, Purpose::Shutdown);
        }
    }

    pub fn offline(&mut self, issue: Issue) {
        self.shutdown_ack = None;
        self.paused_edit = None;
        self.resume = None;
        self.link.lost();
        self.pending.clear();
        self.queue.clear();
        self.jobs.clear();
        self.loading.waiting = false;
        self.connections.clear();
        self.connection_version += 1;
        self.stats = Stats::default();
        self.issue = Some(issue);
    }

    pub fn deadline(&self) -> Option<Duration> {
        self.pending
            .values()
            .map(|(_, sent)| TIMEOUT.saturating_sub(sent.elapsed()))
            .chain(
                self.shutdown_ack
                    .map(|t| TIMEOUT.saturating_sub(t.elapsed())),
            )
            .min()
    }

    /// Drain a bounded slice per frame. A busy source cannot starve input.
    pub fn pump(&mut self, client: &mut impl CoreClient) -> bool {
        if self.link.phase == Phase::Offline || self.exited {
            return false;
        }
        let mut drained = 0;
        while drained < 64 {
            match client.poll() {
                Ok(None) => break,
                Ok(Some(frame)) => {
                    if let Err(issue) = self.accept(frame) {
                        self.offline(issue);
                        return false;
                    }
                    drained += 1;
                }
                Err(issue) => {
                    if self.link.phase == Phase::Closing
                        && self.shutdown_ack.is_some()
                        && issue == Issue::Offline
                    {
                        self.exited = true;
                        self.shutdown_ack = None;
                        self.effects.push_back(Effect::End);
                    } else {
                        self.offline(issue);
                    }
                    return false;
                }
            }
        }
        if self.deadline() == Some(Duration::ZERO) {
            self.offline(Issue::Timeout);
            return false;
        }
        if self.dirty && !self.loading.waiting && self.link.ready() {
            self.refresh();
        }
        while self.can_submit() {
            let Some((req, p)) = self.queue.pop_front() else {
                break;
            };
            let id = req.id;
            if let Err(e) = client.submit(req) {
                self.offline(e);
                return false;
            }
            self.pending.insert(id, (p, Instant::now()));
        }
        drained == 64
    }

    fn accept(&mut self, frame: Frame) -> Checked<()> {
        match frame {
            Frame::Event { sequence, event } => {
                if self.link.phase == Phase::Closing {
                    return Ok(());
                }
                if sequence <= self.sequence {
                    return Ok(());
                }
                if self.sequence.checked_add(1) != Some(sequence) {
                    self.dirty = true;
                    if !self.pending(Purpose::Status) {
                        self.queue(Command::Status {}, Purpose::Status);
                    }
                    if !self.pending(Purpose::Settings) {
                        self.queue(Command::Settings {}, Purpose::Settings);
                    }
                }
                self.sequence = sequence;
                match &event {
                    Event::State(state) if self.link.ready() => self.apply(state.clone()),
                    Event::Stats(stats) if self.link.phase == Phase::Online => {
                        self.sample(stats.clone())
                    }
                    Event::Catalog => self.dirty = true,
                    Event::Finished { job_id, error, .. } => {
                        self.jobs.remove(job_id);
                        self.dirty = true;
                        if let Some(error) = error {
                            self.last_code = Some(*error);
                            self.issue = Some((*error).into());
                        }
                    }
                    Event::Test { result, .. }
                        if self.test_results.contains_key(&result.profile_id)
                            || self.test_results.len() < MAX_TOTAL_PROFILES =>
                    {
                        self.test_results.insert(result.profile_id, result.clone());
                    }
                    _ => {}
                }
                if matches!(
                    event,
                    Event::Capture(_) | Event::Log { .. } | Event::Finished { .. }
                ) {
                    self.effects.push_back(Effect::Event(event));
                }
            }
            Frame::Response { id, result } => {
                let (purpose, _) = self.pending.remove(&id).ok_or(Issue::Protocol)?;
                if self.link.phase != Phase::Closing || purpose == Purpose::Shutdown {
                    let (token, plan) = self.finish_edit(id);
                    self.reply(token, purpose, result)?;
                    self.restore_connection(plan);
                }
            }
            Frame::Error { id, code } => {
                let (purpose, _) = self.pending.remove(&id).ok_or(Issue::Protocol)?;
                self.last_code = Some(code);
                let issue = Issue::from(code);
                if issue == Issue::Protocol
                    || matches!(
                        purpose,
                        Purpose::Hello | Purpose::Status | Purpose::Shutdown
                    )
                {
                    return Err(issue);
                }
                if self.link.phase == Phase::Closing {
                    return Ok(());
                }
                match purpose {
                    Purpose::Validate
                    | Purpose::Start
                    | Purpose::Stop
                    | Purpose::Pause
                    | Purpose::Recover => {
                        self.paused_edit = None;
                        self.link.next = None;
                        self.link.phase = Phase::Loading;
                        self.queue(Command::Status {}, Purpose::Status);
                    }
                    Purpose::Groups(g) | Purpose::Profiles(g, ..)
                        if g == self.loading.generation =>
                    {
                        self.loading.waiting = false;
                    }
                    _ => {}
                }
                if matches!(issue, Issue::Conflict | Issue::Missing) {
                    self.dirty = true;
                }
                self.issue = Some(issue);
                let (token, plan) = self.finish_edit(id);
                self.effects
                    .push_back(Effect::Failed(token, purpose, issue));
                if issue != Issue::Recovery {
                    self.restore_connection(plan);
                }
            }
        }
        Ok(())
    }

    fn reply(&mut self, id: u64, p: Purpose, result: Reply) -> Checked<()> {
        match (p, result) {
            (
                Purpose::Hello,
                Reply::Hello {
                    version: VERSION,
                    capabilities,
                    max_frame,
                },
            ) if (1..=MAX_FRAME).contains(&max_frame) => {
                self.capabilities = capabilities;
                self.queue(
                    Command::Subscribe {
                        topics: vec![
                            Topic::State,
                            Topic::Catalog,
                            Topic::Jobs,
                            Topic::Log,
                            Topic::Capture,
                        ],
                    },
                    Purpose::Subscribe,
                );
                self.queue(Command::Status {}, Purpose::Status);
                self.queue(Command::Settings {}, Purpose::Settings);
                self.dirty = true;
            }
            (Purpose::Subscribe | Purpose::Cancel, Reply::Ok) => {}
            (Purpose::Shutdown, Reply::Ok) => self.shutdown_ack = Some(Instant::now()),
            (Purpose::Status, Reply::Status(state)) => {
                if self.link.ready() || self.link.phase == Phase::Loading {
                    self.apply(state);
                }
            }
            (Purpose::Validate, Reply::Ok) => {
                let start = self.link.next.take().ok_or(Issue::Protocol)?;
                self.queue(Command::Start { start }, Purpose::Start);
            }
            (Purpose::Pause, Reply::Status(state)) => {
                self.apply(state);
                let (op, purpose, plan) = self.paused_edit.take().ok_or(Issue::Protocol)?;
                if self.link.runtime.recovery_pending || self.link.running() {
                    let issue = if self.link.running() {
                        Issue::Active
                    } else {
                        Issue::Recovery
                    };
                    self.issue = Some(issue);
                    self.effects
                        .push_back(Effect::Failed(id, Purpose::Pause, issue));
                } else {
                    let edit = self.queue(op, purpose);
                    self.resume = Some((edit, id, plan));
                }
            }
            (Purpose::Stop, Reply::Status(state)) => {
                self.reset_telemetry();
                match self.link.stopped(state) {
                    Ok(Some((command, purpose))) => {
                        self.queue(command, purpose);
                    }
                    Ok(None) => {}
                    Err(e) => self.issue = Some(e),
                }
            }
            (Purpose::Start | Purpose::Recover, Reply::Status(state)) => self.apply(state),
            (Purpose::Groups(g), Reply::Groups(groups)) => {
                if self.loading.generation != g {
                    return Ok(());
                }
                self.groups = groups;
                self.loading.groups = self
                    .groups
                    .iter()
                    .filter(|g| g.count > 0)
                    .map(|g| g.id)
                    .collect();
                self.next_page(None);
            }
            (Purpose::Profiles(g, group, offset), Reply::Profiles(items)) => {
                if self.loading.generation != g {
                    return Ok(());
                }
                if items.len() > PAGE as usize || items.iter().any(|r| r.group_id != group) {
                    return Err(Issue::Protocol);
                }
                let n = items.len() as u32;
                if self.loading.active_group != Some(group) {
                    self.loading.active_group = Some(group);
                    self.loading.group_count = 0;
                }
                if self.loading.group_count.saturating_add(items.len()) > MAX_PROFILES
                    || self.loading.profiles.len().saturating_add(items.len()) > MAX_TOTAL_PROFILES
                {
                    return Err(Issue::Protocol);
                }
                self.loading.group_count = self.loading.group_count.saturating_add(items.len());
                self.loading.profiles.extend(items.into_iter().map(|item| {
                    let favorite = self.favorites.contains(&item.id);
                    Profile::from_info(item, favorite)
                }));
                let next_offset = offset.checked_add(n);
                let more = n > 0
                    && next_offset
                        .is_some_and(|off| self.group(group).is_some_and(|v| off < v.count));
                self.next_page(more.then(|| (group, next_offset.unwrap_or(offset))));
            }
            (Purpose::Routes(g), Reply::Routes(routes)) => {
                if self.loading.generation != g {
                    return Ok(());
                }
                self.routes = routes;
                if !self.link.running()
                    && self
                        .link
                        .desired
                        .route_id
                        .is_none_or(|id| self.route(id).is_none())
                {
                    self.link.desired.route_id = self.routes.first().map(|r| r.id);
                }
                self.effects.push_back(Effect::Changed);
            }
            (Purpose::Settings, Reply::Settings(data)) => {
                self.settings = *data;
                if !self.link.running() && !self.settings.mixed_enabled {
                    self.link.desired.system_proxy = false;
                }
                self.ready_settings = true;
            }
            (Purpose::Stats, Reply::Stats(stats)) => {
                if self.link.running() {
                    self.sample(stats);
                }
            }
            (Purpose::Connections(offset), Reply::Connections(rows)) => {
                if !self.link.running() {
                    return Ok(());
                }
                let n = rows.len();
                self.staged_connections.extend(rows);
                if n == PAGE as usize && self.staged_connections.len() < 10_000 {
                    let offset = offset.saturating_add(n as u32);
                    self.queue(
                        Command::Connections {
                            offset,
                            limit: PAGE,
                        },
                        Purpose::Connections(offset),
                    );
                } else {
                    self.connections = std::mem::take(&mut self.staged_connections);
                    self.connection_version += 1;
                }
            }
            (Purpose::Test | Purpose::Refresh, Reply::Job(job)) => {
                self.jobs.insert(job);
            }
            (
                Purpose::Hello
                | Purpose::Status
                | Purpose::Validate
                | Purpose::Stop
                | Purpose::Pause
                | Purpose::Start
                | Purpose::Shutdown,
                _,
            ) => return Err(Issue::Protocol),
            (_, reply) => {
                if let (Purpose::RuleSets, Reply::Job(job)) = (p, &reply) {
                    self.jobs.insert(*job);
                }
                if matches!(
                    p,
                    Purpose::Mutate
                        | Purpose::Restore
                        | Purpose::SaveProfile
                        | Purpose::SaveGroup
                        | Purpose::SaveSubscription
                        | Purpose::Prune
                        | Purpose::SaveRoute
                        | Purpose::AddSource
                ) {
                    self.dirty = true;
                }
                if matches!(p, Purpose::SaveSettings | Purpose::Restore) {
                    self.ready_settings = false;
                    self.queue(Command::Settings {}, Purpose::Settings);
                }
                self.effects.push_back(Effect::Reply(id, p, reply));
            }
        }
        Ok(())
    }

    fn next_page(&mut self, next: Option<(Id, u32)>) {
        if let Some((group_id, offset)) =
            next.or_else(|| self.loading.groups.pop_front().map(|id| (id, 0)))
        {
            self.queue(
                Command::Profiles {
                    group_id,
                    offset,
                    limit: PAGE,
                },
                Purpose::Profiles(self.loading.generation, group_id, offset),
            );
        } else {
            self.profiles = Arc::new(std::mem::take(&mut self.loading.profiles));
            self.positions = self
                .profiles
                .iter()
                .enumerate()
                .map(|(i, p)| (p.id, i))
                .collect();
            self.favorites.retain(|id| self.positions.contains_key(id));
            self.test_results
                .retain(|id, _| self.positions.contains_key(id));
            self.loading.waiting = false;
            self.catalog_version += 1;
            if !self.link.running()
                && self
                    .link
                    .selected
                    .is_none_or(|id| self.profile(id).is_none())
            {
                self.link.selected = self.profiles.first().map(|p| p.id);
            }
        }
    }

    fn apply(&mut self, state: Runtime) {
        if state.profile_id != self.link.runtime.profile_id
            || state.started_at != self.link.runtime.started_at
        {
            self.reset_telemetry();
        }
        if state.recovery_pending {
            self.issue = Some(Issue::Recovery);
        }
        self.link.apply(state);
    }

    fn reset_telemetry(&mut self) {
        self.connection_version += 1;
        self.stats = Stats::default();
        self.rates.clear();
        self.connections.clear();
        self.staged_connections.clear();
    }

    fn sample(&mut self, stats: Stats) {
        if stats.at > 0 && self.rates.back().is_none_or(|s| s.at < stats.at) {
            if self.rates.len() >= 60 {
                self.rates.pop_front();
            }
            self.rates.push_back(Rate::from(&stats));
        }
        self.stats = stats;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Pipe {
        sent: std::cell::RefCell<Vec<u64>>,
        frames: VecDeque<Checked<Frame>>,
    }
    impl CoreClient for Pipe {
        fn submit(&self, req: Request) -> Checked<()> {
            self.sent.borrow_mut().push(req.id);
            Ok(())
        }
        fn poll(&mut self) -> Checked<Option<Frame>> {
            self.frames.pop_front().transpose()
        }
        async fn receive(&mut self) -> Checked<Frame> {
            self.frames.pop_front().unwrap_or(Err(Issue::Offline))
        }
    }

    #[test]
    fn window_is_bounded_and_quit_drains_only_dispatched_requests() {
        let mut store = Store::default();
        let mut pipe = Pipe::default();
        for _ in 0..10 {
            store.queue(Command::Status {}, Purpose::Status);
        }
        store.pump(&mut pipe);
        assert_eq!(&*pipe.sent.borrow(), &[1, 2, 3, 4]);
        assert!(!store.has_outgoing());
        store.shutdown();
        for id in 1..=4 {
            assert!(!store.has_outgoing());
            pipe.frames.push_back(Ok(Frame::Response {
                id,
                result: Reply::Status(Runtime::default()),
            }));
            store.pump(&mut pipe);
        }
        assert_eq!(&*pipe.sent.borrow(), &[1, 2, 3, 4, 11]);
        pipe.frames.push_back(Ok(Frame::Response {
            id: 11,
            result: Reply::Ok,
        }));
        store.pump(&mut pipe);
        assert!(!store.exited && store.deadline().is_some());
        pipe.frames.push_back(Err(Issue::Offline));
        store.pump(&mut pipe);
        assert!(store.exited && store.deadline().is_none());
    }

    #[test]
    fn early_close_keeps_handshake_and_requires_acknowledgment() {
        let mut store = Store::default();
        let mut pipe = Pipe::default();
        store.start();
        store.shutdown();
        store.pump(&mut pipe);
        assert_eq!(&*pipe.sent.borrow(), &[1]);
        pipe.frames.push_back(Ok(Frame::Response {
            id: 1,
            result: Reply::Hello {
                version: VERSION,
                max_frame: MAX_FRAME,
                capabilities: Capabilities::default(),
            },
        }));
        store.pump(&mut pipe);
        assert_eq!(&*pipe.sent.borrow(), &[1, 2]);
        pipe.frames.push_back(Err(Issue::Offline));
        store.pump(&mut pipe);
        assert!(!store.exited);
        assert_eq!(store.link.phase, Phase::Offline);
        assert_eq!(store.issue, Some(Issue::Offline));
    }

    #[test]
    fn shutdown_has_a_deadline_even_after_reply() {
        let mut store = Store::default();
        store.link.phase = Phase::Closing;
        store.shutdown_ack = Some(Instant::now() - TIMEOUT);
        store.pump(&mut Pipe::default());
        assert_eq!(store.link.phase, Phase::Offline);
        assert_eq!(store.issue, Some(Issue::Timeout));
        assert_eq!(store.deadline(), None);
    }

    #[test]
    fn no_optimistic_connection_and_no_duplicate_start() {
        let mut link = Link::default();
        link.apply(Runtime::default());
        let start = Start {
            profile_id: 0,
            system_proxy: true,
            ..Start::default()
        };
        assert!(matches!(
            link.begin(start.clone()),
            Ok((Command::Validate { .. }, _))
        ));
        assert_eq!(link.phase, Phase::Connecting);
        assert_eq!(link.runtime.profile_id, None);
        assert!(matches!(link.begin(start), Err(Issue::Busy)));
        link.lost();
        assert_eq!(link.phase, Phase::Offline);
        assert_eq!(link.next, None);
    }

    #[test]
    fn switching_requires_confirmed_stop_and_successful_recovery() {
        let mut link = Link::default();
        link.apply(Runtime {
            profile_id: Some(7),
            ..Runtime::default()
        });
        let plan = Start {
            profile_id: 9,
            tun: true,
            ..Start::default()
        };
        assert!(matches!(link.begin(plan), Ok((Command::Stop {}, _))));
        assert_eq!(link.current(), Some(7));
        assert!(matches!(
            link.stopped(Runtime {
                recovery_pending: true,
                ..Runtime::default()
            }),
            Err(Issue::Recovery)
        ));
        assert_eq!(link.next, None);
        assert!(!link.runtime.tun);
    }

    #[test]
    fn active_route_edit_waits_for_stop_and_resumes_after_save() {
        let mut store = Store::default();
        store.link.apply(Runtime {
            profile_id: Some(7),
            route_id: Some(4),
            system_proxy: true,
            ..Default::default()
        });
        let command = Command::Exceptions {
            route_ids: vec![4],
            entries: vec!["domain:example.org".into()],
            remove: false,
        };
        let token = store.pause_for_edit(command, Purpose::Mutate).unwrap();
        assert!(matches!(
            store.queue.pop_front().unwrap().0.command,
            Command::Stop {}
        ));
        assert!(store.queue.is_empty());
        store
            .pending
            .insert(token, (Purpose::Pause, Instant::now()));
        store
            .accept(Frame::Response {
                id: token,
                result: Reply::Status(Runtime::default()),
            })
            .unwrap();
        let (request, purpose) = store.queue.pop_front().unwrap();
        assert!(matches!(request.command, Command::Exceptions { .. }));
        assert!(store.queue.is_empty());
        store.pending.insert(request.id, (purpose, Instant::now()));
        store
            .accept(Frame::Response {
                id: request.id,
                result: Reply::Ok,
            })
            .unwrap();
        assert!(
            matches!(store.effects.pop_front(),Some(Effect::Reply(id,Purpose::Mutate,Reply::Ok)) if id==token)
        );
        assert!(
            matches!(store.queue.pop_front().unwrap().0.command,Command::Validate{start} if start.profile_id==7&&start.route_id==Some(4)&&start.system_proxy)
        );
        assert_eq!(store.link.phase, Phase::Connecting);
    }

    #[test]
    fn recovery_or_disconnect_clears_deferred_settings() {
        for lost in [true, false] {
            let mut store = Store::default();
            store.link.apply(Runtime {
                profile_id: Some(7),
                ..Default::default()
            });
            let token = store
                .pause_for_edit(
                    Command::SetSettings {
                        settings: Box::default(),
                    },
                    Purpose::SaveSettings,
                )
                .unwrap();
            store.queue.clear();
            if lost {
                store.offline(Issue::Offline);
            } else {
                store
                    .pending
                    .insert(token, (Purpose::Pause, Instant::now()));
                store
                    .accept(Frame::Response {
                        id: token,
                        result: Reply::Status(Runtime {
                            recovery_pending: true,
                            ..Default::default()
                        }),
                    })
                    .unwrap();
                assert_eq!(store.issue, Some(Issue::Recovery));
            }
            assert!(!store.has_outgoing() && store.paused_edit.is_none() && store.resume.is_none());
        }
    }

    #[test]
    fn interrupted_session_drops_pending_mutations() {
        let mut store = Store::default();
        store.queue(Command::DeleteProfiles { ids: vec![42] }, Purpose::Mutate);
        store.offline(Issue::Offline);
        assert!(store.queue.is_empty());
        assert_eq!(store.link.phase, Phase::Offline);
        assert!(
            store
                .accept(Frame::Response {
                    id: 1,
                    result: Reply::Ok
                })
                .is_err()
        );
    }

    #[test]
    fn shutdown_error_goes_offline_instead_of_reloading() {
        let mut store = Store::default();
        let mut pipe = Pipe::default();
        store.link.phase = Phase::Idle;
        store.shutdown();
        store.pump(&mut pipe);
        pipe.frames.push_back(Ok(Frame::Error {
            id: 1,
            code: Error::Internal,
        }));
        store.pump(&mut pipe);
        assert_eq!(store.link.phase, Phase::Offline);
        assert_eq!(store.issue, Some(Issue::Storage));
        assert!(store.queue.is_empty());
    }

    #[test]
    fn catalog_reload_prunes_stale_test_results() {
        let mut store = Store::default();
        store.test_results.insert(
            1,
            TestResult {
                profile_id: 1,
                ..TestResult::default()
            },
        );
        store.test_results.insert(
            99,
            TestResult {
                profile_id: 99,
                ..TestResult::default()
            },
        );
        store.loading.profiles.push(Profile {
            id: 1,
            group: 1,
            name: "Keep".into(),
            protocol: "socks".into(),
            host: "example.org".into(),
            port: 1080,
            country: String::new(),
            latency: None,
            unavailable: false,
            traffic: 0,
            favorite: false,
        });
        store.next_page(None);
        assert!(store.test_results.contains_key(&1));
        assert!(!store.test_results.contains_key(&99));
    }

    #[test]
    fn resync_on_event_gap_and_bounded_graph() {
        let mut store = Store::default();
        store
            .accept(Frame::Event {
                sequence: 4,
                event: Event::Catalog,
            })
            .unwrap();
        assert!(store.pending(Purpose::Status));
        // Repeated sequence gaps must not multiply queued resync commands.
        for seq in (6..200).step_by(2) {
            store
                .accept(Frame::Event {
                    sequence: seq,
                    event: Event::Catalog,
                })
                .unwrap();
        }
        assert_eq!(store.queue.len(), 2);
        for at in 1..=100 {
            store.sample(Stats {
                at,
                ..Stats::default()
            });
        }
        assert_eq!(store.rates.len(), 60);
        assert_eq!(store.rates.front().unwrap().at, 41);
    }

    #[test]
    fn test_results_map_is_bounded_on_event_spam() {
        let mut store = Store::default();
        for n in 0..=(MAX_TOTAL_PROFILES as Id + 25) {
            store
                .accept(Frame::Event {
                    sequence: n as u64 + 1,
                    event: Event::Test {
                        job_id: 1,
                        result: TestResult {
                            profile_id: n,
                            ..Default::default()
                        },
                    },
                })
                .unwrap();
        }
        assert_eq!(store.test_results.len(), MAX_TOTAL_PROFILES);
    }

    #[test]
    fn profile_limit_is_enforced_per_group_with_total_ceiling() {
        let mut store = Store {
            loading: Loading {
                generation: 1,
                waiting: true,
                groups: VecDeque::from([2]),
                ..Loading::default()
            },
            ..Default::default()
        };
        store
            .accept(Frame::Response {
                id: 0,
                result: Reply::Ok,
            })
            .ok();
        let make_batch = |group_id: Id, start: Id, count: usize| {
            (0..count)
                .map(|i| ProfileInfo {
                    id: start + i as Id,
                    group_id,
                    name: format!("N{}", start + i as Id),
                    kind: Protocol::Socks,
                    server: Some("example.org".into()),
                    port: Some(1080),
                    latency_ms: None,
                    latency_at: 0,
                    upload: 0,
                    download: 0,
                    country: None,
                    exit_ip: None,
                    download_bps: None,
                    upload_bps: None,
                })
                .collect::<Vec<_>>()
        };
        store.groups = vec![
            GroupInfo {
                id: 1,
                name: "G1".into(),
                archived: false,
                subscribed: false,
                last_update: 0,
                count: 6_000,
                quota: Quota::default(),
            },
            GroupInfo {
                id: 2,
                name: "G2".into(),
                archived: false,
                subscribed: false,
                last_update: 0,
                count: 6_000,
                quota: Quota::default(),
            },
        ];
        // Load 6,000 profiles in group 1 and 6,000 in group 2 (12,000 total > MAX_PROFILES).
        let mut next_id = 1;
        for gid in [1, 2] {
            let mut offset = 0u32;
            while (offset as usize) < 6_000 {
                let batch_len = (6_000 - offset as usize).min(PAGE as usize);
                store
                    .reply(
                        1,
                        Purpose::Profiles(1, gid, offset),
                        Reply::Profiles(make_batch(gid, next_id, batch_len)),
                    )
                    .unwrap();
                next_id += batch_len as Id;
                offset += batch_len as u32;
            }
        }
        assert_eq!(store.profiles.len(), 12_000);

        // Exceeding MAX_PROFILES within a single group must fail with Protocol.
        let mut store2 = Store {
            loading: Loading {
                generation: 1,
                waiting: true,
                active_group: Some(1),
                group_count: MAX_PROFILES,
                ..Loading::default()
            },
            ..Default::default()
        };
        assert_eq!(
            store2.reply(
                1,
                Purpose::Profiles(1, 1, MAX_PROFILES as u32),
                Reply::Profiles(make_batch(1, 50_000, 1)),
            ),
            Err(Issue::Protocol)
        );
    }
}
