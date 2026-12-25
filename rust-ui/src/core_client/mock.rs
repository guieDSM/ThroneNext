//! In-memory v1 peer for previews. Does not change Windows, open sockets, read
//! existing profiles, or synthesize success for unsupported core operations.
use super::{
    Command, Event, ExportFormat, Frame, Log, Output, Preview, Reply, Topic, WireLevel, Worker,
    demo_data::{self, Records},
    dto::*,
};
use crate::{
    routes::{Decision as PreviewDecision, Document, Target as Selector},
    validation::Issue,
};
use std::{collections::BTreeMap, thread};

mod otp;
mod selector;

pub(super) fn spawn(worker: Worker, empty: bool) -> crate::validation::Checked<()> {
    thread::Builder::new()
        .name("preview-core".into())
        .spawn(move || {
            let mut peer = Peer::new(empty);
            peer.run(worker);
        })
        .map_err(|_| Issue::Offline)?;
    Ok(())
}

#[derive(Clone)]
struct Snapshot {
    data: Records,
    settings: Settings,
    group_order: BTreeMap<Id, usize>,
    profile_order: BTreeMap<Id, usize>,
    otp: BTreeMap<Id, Otp>,
    otp_order: BTreeMap<Id, usize>,
}

struct Peer {
    snapshots: BTreeMap<i64, Snapshot>,
    data: Records,
    settings: Settings,
    runtime: Runtime,
    history: BTreeMap<(Id, Id), SelectorUsage>,
    stats: Stats,
    topics: Vec<Topic>,
    sequence: u64,
    events: Vec<Event>,
    job: u64,
    group_order: BTreeMap<Id, usize>,
    profile_order: BTreeMap<Id, usize>,
    otp: BTreeMap<Id, Otp>,
    otp_order: BTreeMap<Id, usize>,
}

impl Peer {
    fn new(empty: bool) -> Self {
        Self {
            snapshots: BTreeMap::new(),
            data: Records::new(empty),
            settings: Settings::default(),
            runtime: Runtime::default(),
            history: BTreeMap::new(),
            topics: vec![],
            sequence: 0,
            events: vec![],
            job: 0,
            group_order: BTreeMap::new(),
            profile_order: BTreeMap::new(),
            otp: if empty {
                BTreeMap::new()
            } else {
                BTreeMap::from([(
                    1,
                    Otp {
                        name: "Demo".into(),
                        issuer: "example.org".into(),
                        secret: Secret("JBSWY3DPEHPK3PXP".into()),
                        ..Default::default()
                    },
                )])
            },
            otp_order: BTreeMap::new(),
            stats: Stats::default(),
        }
    }

    fn run(&mut self, mut worker: Worker) {
        let mut session = throne_ipc::Session::default();
        while let Some(request) = worker.requests.blocking_recv() {
            let id = request.id;
            let last = matches!(request.command, Command::Shutdown {});
            let result = session
                .accept(&request)
                .and_then(|_| self.execute(request.command));
            let frame = match result {
                Ok(result) => Frame::Response { id, result },
                Err(code) => Frame::Error { id, code },
            };
            if !worker.output.send(Ok(frame)) {
                break;
            }
            if last {
                worker.output.send(Err(Issue::Offline));
                break;
            }
            for event in std::mem::take(&mut self.events) {
                if !self.emit(event, &worker.output) {
                    return;
                }
            }
        }
    }

    fn emit(&mut self, event: Event, output: &Output) -> bool {
        if self.topics.contains(&event.topic()) {
            self.sequence += 1;
            return output.send(Ok(Frame::Event {
                sequence: self.sequence,
                event,
            }));
        }
        true
    }

    fn log(&mut self, message: Log) {
        self.events.push(Event::Log {
            at: now(),
            level: WireLevel::Info,
            message,
            code: None,
        });
    }

    fn finish(&mut self, changes: Option<Changes>) -> Reply {
        self.job += 1;
        self.events.push(Event::Finished {
            job_id: self.job,
            error: None,
            changes,
        });
        Reply::Job(self.job)
    }

    fn next_stats(&mut self) -> Stats {
        let at = now();
        if self.runtime.profile_id.is_some() && self.stats.at != at {
            let n = (at % 83) as u64;
            let down = (n * n * 5132 % 2_400_000) + 311_872;
            let up = (n * 9153 % 428_191) + 36_219;
            self.stats.delta = Bytes { down, up };
            self.stats.totals.add_bytes(self.stats.delta);
            self.stats.at = at;
            self.stats.elapsed_ms = 1000;
            self.stats.connections = 4;
            self.stats.memory_bytes = Some(29_515_776);
        }
        self.stats.clone()
    }

    fn validate_start(&self, start: &Start) -> Result<()> {
        crate::validation::listener(&self.settings, start).map_err(|_| Error::InvalidConfig)?;
        if !self.data.profiles.contains_key(&start.profile_id)
            || start
                .route_id
                .is_some_and(|id| !self.data.routes.contains_key(&id))
        {
            return Err(Error::NotFound);
        }
        if self.runtime.profile_id.is_some() {
            return Err(Error::Busy);
        }
        if self.data.profiles[&start.profile_id].1.kind == Protocol::Autoselector
            && self.plan(start.profile_id)?.built.is_empty()
        {
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    fn snapshot(&mut self) -> Result<BackupInfo> {
        if self.runtime.profile_id.is_some() {
            return Err(Error::Busy);
        }
        if self.snapshots.len() >= 20 {
            return Err(Error::LimitExceeded);
        }
        let at = self
            .snapshots
            .last_key_value()
            .map_or_else(now, |(&t, _)| now().max(t + 1));
        self.snapshots.insert(
            at,
            Snapshot {
                data: self.data.clone(),
                settings: self.settings.clone(),
                group_order: self.group_order.clone(),
                profile_order: self.profile_order.clone(),
                otp: self.otp.clone(),
                otp_order: self.otp_order.clone(),
            },
        );
        Ok(BackupInfo { at, bytes: 0 })
    }

    fn restore(&mut self, at: i64, parts: &[BackupPart]) -> Result<BackupInfo> {
        use BackupPart::*;
        if parts.is_empty()
            || parts.len() > BackupPart::ALL.len()
            || parts
                .iter()
                .enumerate()
                .any(|(i, p)| parts[..i].contains(p))
        {
            return Err(Error::InvalidInput);
        }
        let source = self.snapshots.get(&at).ok_or(Error::NotFound)?.clone();
        let undo = self.snapshot()?;
        if parts.contains(&Profiles) {
            self.data.groups = source.data.groups;
            self.data.profiles = source.data.profiles;
            self.data.updated = source.data.updated;
            self.data.latency = source.data.latency;
            self.profile_order = source.profile_order;
            self.group_order = source.group_order;
        }
        if parts.contains(&Routes) {
            self.data.routes = source.data.routes;
        }
        if parts.contains(&Settings) {
            self.settings = source.settings;
        }
        if parts.contains(&Traffic) {
            self.data.traffic = source.data.traffic;
        }
        if parts.contains(&Otp) {
            self.otp = source.otp;
            self.otp_order = source.otp_order;
        }
        self.events.push(Event::Catalog);
        Ok(undo)
    }

    fn forget_profile(&mut self, id: Id) {
        self.data.profiles.remove(&id);
        self.data.latency.remove(&id);
        self.data.traffic.remove(&id);
        self.profile_order.remove(&id);
    }

    fn prune(&mut self, group: Id, unavailable: bool) -> Result<Changes> {
        if !self.data.groups.contains_key(&group) {
            return Err(Error::NotFound);
        }
        let mut members = self
            .data
            .profiles
            .iter()
            .filter(|(_, (g, _))| *g == group)
            .collect::<Vec<_>>();
        members.sort_by_key(|(id, _)| self.profile_order.get(*id).copied().unwrap_or(usize::MAX));
        let mut seen = std::collections::HashSet::new();
        let mut changes = Changes::default();
        for (&id, (_, profile)) in members {
            let remove = if unavailable {
                self.data.latency.get(&id).is_some_and(|ms| *ms < 0)
            } else {
                !seen.insert((profile.kind.as_str(), &profile.settings))
            };
            if remove && self.runtime.profile_id != Some(id) {
                changes.removed.push(id);
            } else {
                changes.unchanged += 1;
            }
        }
        for &id in &changes.removed {
            self.forget_profile(id);
        }
        Ok(changes)
    }

    fn execute(&mut self, command: Command) -> Result<Reply> {
        use Command::*;
        Ok(match command {
            Hello {} => Reply::Hello {
                version: super::VERSION,
                max_frame: MAX_FRAME,
                capabilities: Capabilities {
                    sing_box: true,
                    xray: true,
                    system_proxy: true,
                    system_dns: true,
                    privileged: true,
                    protected_storage: false,
                    default_interface: None,
                },
            },
            Subscribe { topics } => {
                self.topics = topics;
                Reply::Ok
            }
            Status {} => Reply::Status(self.runtime.clone()),
            Migration {} => {
                Reply::Migration(
                    (!self.data.profiles.is_empty()).then(|| super::dto::Migration {
                        profiles: 2,
                        quarantined: 1,
                        ..Default::default()
                    }),
                )
            }
            LegacyItems { offset, limit } => Reply::LegacyItems(
                [
                    LegacyItem {
                        category: LegacyCategory::Profile,
                        source_id: 14,
                    },
                    LegacyItem {
                        category: LegacyCategory::Settings,
                        source_id: 0,
                    },
                ]
                .into_iter()
                .skip(offset as usize)
                .take(limit as usize)
                .collect(),
            ),
            ReadLegacy { item, offset: 0 } => Reply::LegacyChunk(LegacyChunk {
                data: Secret(serde_json::json!({"example":true,"original":item}).to_string()),
                next: None,
            }),
            Backups {} => Reply::Backups(
                self.snapshots
                    .keys()
                    .rev()
                    .map(|&at| BackupInfo { at, bytes: 0 })
                    .collect(),
            ),
            Backup {} => Reply::Backup(self.snapshot()?),
            Restore { at, parts } => Reply::Backup(self.restore(at, &parts)?),
            OtpList {} => {
                let mut entries = self
                    .otp
                    .iter()
                    .map(|(&id, e)| OtpInfo {
                        id,
                        name: e.name.clone(),
                        issuer: e.issuer.clone(),
                        kind: e.kind,
                    })
                    .collect::<Vec<_>>();
                entries.sort_by_key(|entry| {
                    self.otp_order.get(&entry.id).copied().unwrap_or(usize::MAX)
                });
                Reply::OtpList(entries)
            }
            OrderOtp { ids } => {
                self.otp_order = checked_order(&ids, self.otp.keys().copied())?;
                Reply::Ok
            }
            OtpSave { id, entry } => {
                let id = valid_or_next(id, &self.otp)?;
                text(&entry.name, 256)?;
                text(&entry.secret.0, 1024)?;
                self.otp.insert(id, entry);
                Reply::Id(id)
            }
            OtpDelete { id } => {
                self.otp.remove(&id).ok_or(Error::NotFound)?;
                self.otp_order.remove(&id);
                Reply::Ok
            }
            OtpCode { id } => {
                let e = self.otp.get(&id).ok_or(Error::NotFound)?;
                Reply::Code(super::dto::OtpCode {
                    code: Secret("0".repeat(usize::from(e.digits.min(10)))),
                    remaining: (e.kind == OtpKind::Totp).then_some(30),
                })
            }
            OtpImport { data } => {
                let mut entries = otp::parse(&data.0)?;
                if entries.len() != 1 {
                    return Err(Error::InvalidInput);
                }
                let id = valid_or_next(None, &self.otp)?;
                self.otp.insert(id, entries.remove(0));
                Reply::Id(id)
            }
            OtpImportBatch { data } => {
                let entries = otp::parse(&data.0)?;
                let mut ids = Vec::with_capacity(entries.len());
                for entry in entries {
                    let id = valid_or_next(None, &self.otp)?;
                    self.otp.insert(id, entry);
                    ids.push(id);
                }
                Reply::Ids(ids)
            }
            OtpExport { id } => Reply::Export(otp::export(&self.otp, &[id], OtpFormat::Links)?),
            OtpExportBatch { ids, format } => Reply::Export(otp::export(&self.otp, &ids, format)?),
            Settings {} => Reply::Settings(Box::new(self.settings.clone())),
            SetSettings { settings } => {
                if self.runtime.profile_id.is_some() {
                    return Err(Error::Busy);
                }
                crate::validation::settings(&settings).map_err(|_| Error::InvalidConfig)?;
                self.settings = *settings;
                Reply::Ok
            }
            Validate { start } => {
                self.validate_start(&start)?;
                Reply::Ok
            }
            Start { start } => {
                self.validate_start(&start)?;
                self.record_build(start.profile_id)?;
                self.runtime = Runtime {
                    profile_id: Some(start.profile_id),
                    route_id: start.route_id,
                    mixed_port: self.settings.mixed_enabled.then_some(
                        if self.settings.mixed_port == 0 {
                            51248
                        } else {
                            self.settings.mixed_port
                        },
                    ),
                    tun: start.tun,
                    system_proxy: start.system_proxy,
                    system_dns: start.system_dns,
                    started_at: Some(now()),
                    recovery_pending: false,
                };
                self.stats = Default::default();
                self.events.push(Event::State(self.runtime.clone()));
                self.log(Log::Started);
                Reply::Status(self.runtime.clone())
            }
            Stop {} | Recover {} => {
                self.runtime = Runtime::default();
                self.stats = Default::default();
                self.events.push(Event::State(self.runtime.clone()));
                self.log(Log::Stopped);
                Reply::Status(self.runtime.clone())
            }
            Groups {} => {
                let mut groups = self.data.groups.iter().collect::<Vec<_>>();
                groups.sort_by_key(|(id, _)| {
                    self.group_order.get(*id).copied().unwrap_or(usize::MAX)
                });
                Reply::Groups(
                    groups
                        .into_iter()
                        .map(|(&id, g)| {
                            let subscribed = g.subscription.is_some();
                            GroupInfo {
                                id,
                                name: g.name.clone(),
                                archived: g.archived,
                                subscribed,
                                last_update: self
                                    .data
                                    .updated
                                    .get(&id)
                                    .copied()
                                    .unwrap_or_default(),
                                count: self
                                    .data
                                    .profiles
                                    .values()
                                    .filter(|(gid, _)| *gid == id)
                                    .count() as u32,
                                quota: if subscribed && id <= 3 {
                                    Quota {
                                        download: Some(id as u64 * 7930545121),
                                        upload: Some(834592784),
                                        total: Some(107374182400),
                                        expires_at: None,
                                    }
                                } else {
                                    Quota::default()
                                },
                            }
                        })
                        .collect(),
                )
            }
            OrderGroups { ids } => {
                self.group_order = checked_order(&ids, self.data.groups.keys().copied())?;
                Reply::Ok
            }
            OrderProfiles { group_id, ids } => {
                let orders = checked_order(
                    &ids,
                    self.data
                        .profiles
                        .iter()
                        .filter_map(|(&id, (gid, _))| (*gid == group_id).then_some(id)),
                )?;
                self.profile_order.extend(orders);
                Reply::Ok
            }
            GetGroup { id } => {
                Reply::Group(self.data.groups.get(&id).ok_or(Error::NotFound)?.clone())
            }
            SaveGroup { id, group } => {
                text(&group.name, 256)?;
                if let Some(url) = &group.subscription {
                    remote_url(&url.0)?;
                }
                let id = valid_or_next(id, &self.data.groups)?;
                self.data.groups.insert(id, group);
                Reply::Id(id)
            }
            DeleteGroup { id } => {
                if !self.data.groups.contains_key(&id) {
                    return Err(Error::NotFound);
                }
                let has_selector_ref = self.data.profiles.values().any(|(_, p)| {
                    p.kind == Protocol::Autoselector && p.settings["gid"].as_i64() == Some(id)
                });
                if self.data.groups.len() <= 1
                    || self.data.profiles.values().any(|(gid, _)| *gid == id)
                    || has_selector_ref
                {
                    return Err(Error::Conflict);
                }
                self.data.groups.remove(&id);
                self.group_order.remove(&id);
                Reply::Ok
            }
            Profiles {
                group_id,
                offset,
                limit,
            } => {
                let mut items = self
                    .data
                    .profiles
                    .iter()
                    .filter(|(_, (gid, _))| *gid == group_id)
                    .collect::<Vec<_>>();
                items.sort_by_key(|(id, _)| {
                    self.profile_order.get(*id).copied().unwrap_or(usize::MAX)
                });
                Reply::Profiles(
                    items
                        .into_iter()
                        .skip(offset as usize)
                        .take(limit as usize)
                        .map(|(&id, (gid, profile))| self.data.info(id, *gid, profile))
                        .collect(),
                )
            }
            GetProfile { id } => Reply::Profile(
                self.data
                    .profiles
                    .get(&id)
                    .ok_or(Error::NotFound)?
                    .1
                    .clone(),
            ),
            SaveProfile {
                id,
                group_id,
                profile,
            } => {
                if !self.data.groups.contains_key(&group_id) {
                    return Err(Error::NotFound);
                }
                text(&profile.name, 256)?;
                let id = valid_or_next(id, &self.data.profiles)?;
                if self.runtime.profile_id == Some(id) {
                    return Err(Error::Busy);
                }
                self.data.profiles.insert(id, (group_id, profile));
                Reply::Id(id)
            }
            CopyProfiles { ids, group_id } => {
                if ids.is_empty()
                    || !self.data.groups.contains_key(&group_id)
                    || ids.iter().any(|id| !self.data.profiles.contains_key(id))
                {
                    return Err(Error::NotFound);
                }
                let mut changes = Changes::default();
                for id in ids {
                    let profile = self.data.profiles[&id].1.clone();
                    let copy = valid_or_next(None, &self.data.profiles)?;
                    self.data.profiles.insert(copy, (group_id, profile));
                    changes.added.push(copy);
                }
                Reply::Changes(changes)
            }
            Deduplicate { group_id } => Reply::Changes(self.prune(group_id, false)?),
            RemoveUnavailable { group_id } => Reply::Changes(self.prune(group_id, true)?),
            MoveProfiles { ids, group_id } => {
                if !self.data.groups.contains_key(&group_id)
                    || ids.iter().any(|i| !self.data.profiles.contains_key(i))
                {
                    return Err(Error::NotFound);
                }
                for id in ids {
                    if let Some(entry) = self.data.profiles.get_mut(&id) {
                        entry.0 = group_id;
                    }
                    self.profile_order.remove(&id);
                }
                Reply::Ok
            }
            DeleteProfiles { ids } => {
                if self.runtime.profile_id.is_some_and(|id| ids.contains(&id)) {
                    return Err(Error::Busy);
                }
                for id in ids {
                    self.forget_profile(id);
                }
                Reply::Ok
            }
            PreviewImport { data } => Reply::Preview(
                demo_data::import(&data.0)?
                    .into_iter()
                    .map(|p| Preview {
                        name: p.name,
                        kind: p.kind,
                    })
                    .collect(),
            ),
            PreviewSource { data } => Reply::Sources(demo_data::sources(data.0.trim())?),
            PreviewRoute { data } => Reply::Route(Box::new(
                Document::parse(&data.0, "Imported")
                    .and_then(Document::into_route)
                    .map_err(|_| Error::InvalidRoute)?,
            )),
            Import {
                group_id,
                data,
                replace,
            } => {
                if !self.data.groups.contains_key(&group_id) {
                    return Err(Error::NotFound);
                }
                let incoming = demo_data::import(&data.0)?;
                let mut existing: BTreeMap<Id, Profile> = self
                    .data
                    .profiles
                    .iter()
                    .filter(|(_, (gid, _))| *gid == group_id)
                    .map(|(&id, (_, p))| (id, p.clone()))
                    .collect();
                let mut seen_key = std::collections::HashSet::new();
                let mut changes = Changes::default();
                let mut new_order = Vec::new();
                let mut staged = Vec::new();
                for profile in incoming {
                    let key = (profile.kind.as_str().to_owned(), profile.settings.clone());
                    if !seen_key.insert(key.clone()) {
                        continue;
                    }
                    let exact = existing
                        .iter()
                        .find(|(_, p)| p.kind == profile.kind && p.settings == profile.settings)
                        .map(|(&id, p)| (id, replace && p.name != profile.name));
                    let matched = exact.or_else(|| {
                        if !replace {
                            return None;
                        }
                        let matches: Vec<Id> = existing
                            .iter()
                            .filter(|(_, p)| p.kind == profile.kind && p.name == profile.name)
                            .map(|(&id, _)| id)
                            .collect();
                        (matches.len() == 1).then(|| (matches[0], true))
                    });
                    if let Some((id, needs_update)) = matched {
                        existing.remove(&id);
                        if needs_update && self.runtime.profile_id == Some(id) {
                            return Err(Error::Busy);
                        }
                        staged.push((Some(id), needs_update, profile));
                    } else {
                        staged.push((None, true, profile));
                    }
                }
                if replace
                    && self
                        .runtime
                        .profile_id
                        .is_some_and(|active| existing.contains_key(&active))
                {
                    return Err(Error::Busy);
                }
                for (matched_id, needs_update, profile) in staged {
                    let id = match matched_id {
                        Some(id) if !needs_update => {
                            changes.unchanged += 1;
                            id
                        }
                        Some(id) => {
                            self.data.profiles.insert(id, (group_id, profile));
                            changes.updated.push(id);
                            id
                        }
                        None => {
                            let id = valid_or_next(None, &self.data.profiles)?;
                            self.data.profiles.insert(id, (group_id, profile));
                            changes.added.push(id);
                            id
                        }
                    };
                    new_order.push(id);
                }
                if replace {
                    for id in existing.into_keys() {
                        self.forget_profile(id);
                        changes.removed.push(id);
                    }
                    changes.removed.sort_unstable();
                    for (pos, id) in new_order.into_iter().enumerate() {
                        self.profile_order.insert(id, pos);
                    }
                }
                Reply::Changes(changes)
            }
            Export { ids, format } => {
                let items = ids
                    .iter()
                    .map(|id| {
                        self.data
                            .profiles
                            .get(id)
                            .map(|(_, p)| p)
                            .ok_or(Error::NotFound)
                    })
                    .collect::<Result<Vec<_>>>()?;
                let links = || -> Result<String> {
                    items
                        .iter()
                        .map(|p| {
                            let raw = serde_json::to_vec(p).map_err(|_| Error::InvalidProfile)?;
                            Ok(format!("throne://add/{}", encode64(&raw)))
                        })
                        .collect::<Result<Vec<_>>>()
                        .map(|v| v.join("\n"))
                };
                Reply::Export(Secret(match format {
                    ExportFormat::Json => {
                        serde_json::to_string_pretty(&items).map_err(|_| Error::InvalidProfile)?
                    }
                    ExportFormat::Links => links()?,
                    ExportFormat::Base64 => encode64(links()?.as_bytes()),
                }))
            }
            Refresh { group_id } => {
                let group = self.data.groups.get(&group_id).ok_or(Error::NotFound)?;
                if group.subscription.is_none() {
                    return Err(Error::InvalidSubscription);
                }
                self.data.updated.insert(group_id, now());
                self.log(Log::Refresh);
                let unchanged = self
                    .data
                    .profiles
                    .values()
                    .filter(|(gid, _)| *gid == group_id)
                    .count() as u32;
                self.finish(Some(Changes {
                    unchanged,
                    ..Changes::default()
                }))
            }
            Routes {} => Reply::Routes(
                self.data
                    .routes
                    .iter()
                    .map(|(&id, r)| RouteInfo {
                        id,
                        name: r.name.clone(),
                        count: r.rules.len() as u32,
                        raw: r.raw,
                        remote: r.remote_url.is_some(),
                        last_update: 0,
                    })
                    .collect(),
            ),
            GetRoute { id } => Reply::Route(Box::new(
                self.data.routes.get(&id).ok_or(Error::NotFound)?.clone(),
            )),
            SaveRoute { id, route } => {
                if id.is_some() && self.runtime.route_id == id {
                    return Err(Error::Busy);
                }
                let id = valid_or_next(id, &self.data.routes)?;
                text(&route.name, 256)?;
                if let Some(url) = &route.remote_url {
                    remote_url(&url.0)?;
                }
                self.data.routes.insert(id, *route);
                Reply::Id(id)
            }
            DeleteRoute { id } => {
                if self.runtime.route_id == Some(id) {
                    return Err(Error::Busy);
                }
                self.data.routes.remove(&id).ok_or(Error::NotFound)?;
                Reply::Ok
            }
            ImportRoute { data } => {
                let route = Document::parse(&data.0, "Imported")
                    .and_then(Document::into_route)
                    .map_err(|_| Error::InvalidRoute)?;
                let id = valid_or_next(None, &self.data.routes)?;
                self.data.routes.insert(id, route);
                Reply::Id(id)
            }
            ExportRoute { id, link } => {
                let route = self.data.routes.get(&id).ok_or(Error::NotFound)?;
                if route.rule_set.iter().any(|s| s.file.is_empty()) {
                    return Err(Error::NotFound);
                }
                let doc = Document::from_route(route).map_err(|_| Error::InvalidRoute)?;
                Reply::Export(Secret(if link { doc.link() } else { doc.pretty() }))
            }
            RefreshRoute { id } => {
                if self
                    .data
                    .routes
                    .get(&id)
                    .is_none_or(|r| r.remote_url.is_none())
                {
                    return Err(Error::InvalidRoute);
                }
                self.finish(None)
            }
            Exceptions {
                route_ids,
                entries,
                remove,
            } => {
                self.exceptions(route_ids, &entries, remove)?;
                Reply::Ok
            }
            Explain { route_id, probe } => Reply::Decision(self.explain(route_id, *probe)?),
            Capture { enabled, site } => {
                if enabled {
                    let site = site.ok_or(Error::InvalidInput)?;
                    self.events.push(Event::Capture(super::dto::Capture {
                        site,
                        events: vec![CaptureIssue {
                            host: "stream.example.net".into(),
                            reason: Reason::NetworkError,
                        }],
                        observed: vec!["cdn.example.com".into()],
                        blocked: 1,
                    }));
                }
                Reply::Ok
            }
            Stats {} => Reply::Stats(self.next_stats()),
            Connections { offset, limit } => {
                Reply::Connections(if self.runtime.profile_id.is_some() {
                    demo_data::connections()
                        .into_iter()
                        .skip(offset as usize)
                        .take(limit as usize)
                        .collect()
                } else {
                    vec![]
                })
            }
            Traffic {
                scope,
                from,
                until,
                offset,
                limit,
            } => {
                let mut rows = vec![];
                let mut add = |subject| {
                    let mut bytes = Bytes::default();
                    for bucket in self.data.history(&subject, from, until) {
                        bytes.add_bytes(bucket.bytes);
                    }
                    if bytes != Bytes::default() {
                        rows.push(TrafficRow {
                            subject,
                            bytes,
                            last_bucket: until - 1,
                        });
                    }
                };
                match scope {
                    TrafficScope::Profiles => self
                        .data
                        .profiles
                        .keys()
                        .for_each(|&id| add(Subject::Profile(id))),
                    TrafficScope::Apps => {
                        let apps: std::collections::BTreeSet<_> = demo_data::connections()
                            .into_iter()
                            .map(|c| c.process)
                            .collect();
                        if !self.data.profiles.is_empty() {
                            for app in apps {
                                add(Subject::App(app));
                            }
                        }
                    }
                }
                rows.sort_by_key(|r| std::cmp::Reverse(r.bytes.down.saturating_add(r.bytes.up)));
                let has_more = rows.len() > offset as usize + limit as usize;
                let rows = rows
                    .into_iter()
                    .skip(offset as usize)
                    .take(limit as usize)
                    .collect();
                Reply::Traffic(TrafficPage { rows, has_more })
            }
            History {
                subject,
                from,
                until,
            } => Reply::History(self.data.history(&subject, from, until)),
            Test { ids, kind, .. } => {
                for id in ids {
                    let ms = 18 + (id as u32 * 13) % 97;
                    self.data.latency.insert(id, ms as i32);
                    self.events.push(Event::Test {
                        job_id: self.job + 1,
                        result: TestResult {
                            profile_id: id,
                            latency_ms: Some(ms),
                            elapsed_ms: 1000,
                            bytes: Bytes {
                                down: if kind == TestKind::Download {
                                    4_528_173
                                } else {
                                    0
                                },
                                up: if kind == TestKind::Upload { 853_274 } else { 0 },
                            },
                            exit_ip: (kind == TestKind::ExitIp).then(|| "192.0.2.35".into()),
                            ..TestResult::default()
                        },
                    });
                }
                self.log(Log::Probe);
                self.finish(None)
            }
            ResetTraffic { profile_id } => {
                self.data.traffic.insert(profile_id, 0);
                Reply::Ok
            }
            Cancel { .. } | Shutdown {} => Reply::Ok,
            RuleSets {} => Reply::RuleSets(vec![
                RuleSetInfo {
                    file: "media.srs".into(),
                    bytes: 324_780,
                    managed: false,
                },
                RuleSetInfo {
                    file: "intranet.srs".into(),
                    bytes: 56_320,
                    managed: false,
                },
            ]),
            SelectorPlan { profile_id } => Reply::SelectorPlan(self.plan(profile_id)?),
            SelectorHistory { profile_id } => Reply::SelectorHistory(self.usage(profile_id)?),
            Selector {} => Reply::Selection(self.selection()?),
            Select { member } => self.select(member)?,
            Recheck {} => {
                self.selection()?;
                self.finish(None)
            }
            _ => return Err(Error::Unsupported),
        })
    }

    fn exceptions(&mut self, ids: Vec<Id>, lines: &[String], remove: bool) -> Result<()> {
        if self.runtime.route_id.is_some_and(|id| ids.contains(&id)) {
            return Err(Error::Busy);
        }
        if ids.len() > 64 {
            return Err(Error::LimitExceeded);
        }
        if ids.is_empty() || lines.is_empty() || lines.len() > 256 {
            return Err(Error::InvalidRoute);
        }
        let mut next = Vec::new();
        for id in ids {
            let mut route = self.data.routes.get(&id).ok_or(Error::NotFound)?.clone();
            if route.prevent_modifications || route.remote_url.is_some() {
                return Err(Error::PermissionDenied);
            }
            let doc = Document::from_route(&route).map_err(|_| Error::InvalidRoute)?;
            for line in lines {
                let selector = Selector::from_line(line).map_err(|_| Error::InvalidRoute)?;
                let rule = selector.for_rule(Target::DIRECT, true);
                if remove {
                    route.rules.retain(|r| *r != rule);
                } else if !doc.covered(&selector) && !route.rules.contains(&rule) {
                    route.rules.insert(0, rule);
                }
            }
            next.push((id, route));
        }
        self.data.routes.extend(next);
        Ok(())
    }

    fn explain(&self, id: Id, probe: Probe) -> Result<Decision> {
        let route = self.data.routes.get(&id).ok_or(Error::NotFound)?;
        let doc = Document::from_route(route).map_err(|_| Error::InvalidRoute)?;
        let selector = probe
            .domain
            .map(Selector::Domain)
            .or_else(|| probe.ip.map(|ip| Selector::Network(ip.into())))
            .or_else(|| probe.process_path.map(Selector::App))
            .or_else(|| probe.process_name.map(Selector::Process))
            .ok_or(Error::InvalidInput)?;
        Ok(match doc.decision(&selector) {
            PreviewDecision::Conditional(i) => Decision {
                index: None,
                target: None,
                action: Action::Route,
                conditional: vec![i],
            },
            PreviewDecision::Default(_) => Decision {
                index: None,
                target: Some(route.default_outbound),
                action: Action::Route,
                conditional: vec![],
            },
            PreviewDecision::Rule(i, _) => Decision {
                index: Some(i),
                target: route.rules[i].outbound,
                action: route.rules[i].action,
                conditional: vec![],
            },
        })
    }
}

fn checked_order(ids: &[Id], current: impl Iterator<Item = Id>) -> Result<BTreeMap<Id, usize>> {
    let order = ids
        .iter()
        .copied()
        .enumerate()
        .map(|(i, id)| (id, i))
        .collect::<BTreeMap<_, _>>();
    if order.len() != ids.len() || !order.keys().copied().eq(current) {
        return Err(Error::Conflict);
    }
    Ok(order)
}

fn valid_or_next<T>(id: Option<Id>, items: &BTreeMap<Id, T>) -> Result<Id> {
    match id {
        Some(id) if items.contains_key(&id) => Ok(id),
        Some(_) => Err(Error::NotFound),
        None => Ok(items.keys().next_back().copied().unwrap_or_default() + 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_client::{Backend, CoreClient, Request};

    #[test]
    fn asynchronous_mock_obeys_v1_and_marks_active() {
        let mut client = Backend::Mock { empty: false }.open(|| {}).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            for (i, cmd) in [
                Command::Hello {},
                Command::Subscribe {
                    topics: vec![Topic::State],
                },
                Command::Start {
                    start: Start {
                        profile_id: 1,
                        route_id: Some(1),
                        ..Start::default()
                    },
                },
            ]
            .into_iter()
            .enumerate()
            {
                let id = i as u64 + 1;
                client.submit(Request::new(id, cmd)).unwrap();
                assert!(matches!(client.receive().await,Ok(Frame::Response{id:r,..}) if r==id));
            }
            assert!(matches!(
                client.receive().await,
                Ok(Frame::Event {
                    sequence: 1,
                    event: Event::State(Runtime {
                        profile_id: Some(1),
                        ..
                    })
                })
            ));
        });
    }

    #[test]
    fn bulk_copy_and_cleanup_respect_group_and_active_profile() {
        let mut peer = Peer::new(false);
        let initial = peer.data.profiles.len();
        assert!(
            peer.execute(Command::CopyProfiles {
                ids: vec![1, -2],
                group_id: 2
            })
            .is_err()
        );
        assert_eq!(peer.data.profiles.len(), initial);
        let Reply::Changes(copies) = peer
            .execute(Command::CopyProfiles {
                ids: vec![1, 2],
                group_id: 2,
            })
            .unwrap()
        else {
            panic!()
        };
        peer.runtime.profile_id = Some(copies.added[1]);
        assert_eq!(peer.prune(2, false).unwrap().removed, [copies.added[0]]);
        assert_eq!(peer.prune(2, true).unwrap().removed, [10]);
        assert!(peer.data.profiles.contains_key(&copies.added[1]));
    }

    #[test]
    fn selective_restore_keeps_unselected_changes_and_an_undo_copy() {
        let mut peer = Peer::new(false);
        let original = peer.snapshot().unwrap();
        peer.otp.clear();
        peer.settings.retention_days = 3;
        assert_eq!(peer.restore(original.at, &[]), Err(Error::InvalidInput));
        assert_eq!(peer.snapshots.len(), 1);
        let undo = peer.restore(original.at, &[BackupPart::Otp]).unwrap();
        assert_eq!(peer.otp.len(), 1);
        assert_eq!(peer.settings.retention_days, 3);
        peer.restore(undo.at, &[BackupPart::Otp]).unwrap();
        assert!(peer.otp.is_empty());
    }

    #[test]
    fn mutations_do_not_partially_apply() {
        let mut peer = Peer::new(false);
        let lines = ["domain_suffix:example.com".into()];
        let before = peer.data.routes.clone();
        assert!(peer.exceptions(vec![1, 64], &lines, false).is_err());
        assert_eq!(peer.data.routes, before);
        peer.exceptions(vec![1, 2], &lines, false).unwrap();
        peer.exceptions(vec![1, 2], &lines, false).unwrap();
        assert_eq!(peer.data.routes[&1].rules.len(), before[&1].rules.len() + 1);
        peer.exceptions(vec![1, 2], &lines, true).unwrap();
        assert_eq!(peer.data.routes, before);
    }

    #[test]
    fn mock_matches_core_error_precedence_selector_refs_last_route_and_replace_import() {
        let mut peer = Peer::new(false);
        // DeleteGroup checks NotFound before Conflict.
        assert_eq!(
            peer.execute(Command::DeleteGroup { id: 999 }).err(),
            Some(Error::NotFound)
        );
        // Empty group referenced by an AutoSelector returns Conflict.
        let Reply::Id(empty_gid) = peer
            .execute(Command::SaveGroup {
                id: None,
                group: Group {
                    name: "SelectorTarget".into(),
                    ..Default::default()
                },
            })
            .unwrap()
        else {
            panic!()
        };
        let Reply::Id(sel_id) = peer
            .execute(Command::SaveProfile {
                id: None,
                group_id: 1,
                profile: Profile {
                    name: "Auto".into(),
                    kind: Protocol::Autoselector,
                    settings: serde_json::json!(crate::core_client::dto::Selector {
                        gid: empty_gid,
                        ..Default::default()
                    }),
                },
            })
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(
            peer.execute(Command::DeleteGroup { id: empty_gid }).err(),
            Some(Error::Conflict)
        );
        peer.execute(Command::DeleteProfiles { ids: vec![sel_id] })
            .unwrap();
        peer.execute(Command::DeleteGroup { id: empty_gid })
            .unwrap();

        // Active profile save/delete and active route delete return Busy.
        peer.runtime.profile_id = Some(1);
        peer.runtime.route_id = Some(1);
        let p = peer.data.profiles[&1].1.clone();
        assert_eq!(
            peer.execute(Command::SaveProfile {
                id: Some(1),
                group_id: 2,
                profile: p
            })
            .err(),
            Some(Error::Busy)
        );
        assert_eq!(
            peer.execute(Command::DeleteProfiles { ids: vec![1] }).err(),
            Some(Error::Busy)
        );
        assert_eq!(
            peer.execute(Command::DeleteRoute { id: 1 }).err(),
            Some(Error::Busy)
        );

        // Deleting the last remaining route is allowed once inactive.
        peer.runtime.route_id = None;
        for id in peer.data.routes.keys().copied().collect::<Vec<_>>() {
            peer.execute(Command::DeleteRoute { id }).unwrap();
        }
        assert!(peer.data.routes.is_empty());

        // Import { replace: true } replaces group contents cleanly.
        peer.runtime.profile_id = None;
        let Reply::Id(g) = peer
            .execute(Command::SaveGroup {
                id: None,
                group: Group {
                    name: "Sub".into(),
                    ..Default::default()
                },
            })
            .unwrap()
        else {
            panic!()
        };
        let Reply::Changes(c1) = peer
            .execute(Command::Import {
                group_id: g,
                data: Secret("socks5://a.example.org:1080#A\nsocks5://b.example.org:1080#B".into()),
                replace: false,
            })
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(c1.added.len(), 2);
        let Reply::Changes(c2) = peer
            .execute(Command::Import {
                group_id: g,
                data: Secret(
                    "socks5://a.example.org:1080#A-Renamed\nsocks5://c.example.org:1080#C".into(),
                ),
                replace: true,
            })
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(c2.updated, vec![c1.added[0]]);
        assert_eq!(c2.added.len(), 1);
        assert_eq!(c2.removed, vec![c1.added[1]]);
    }
}
