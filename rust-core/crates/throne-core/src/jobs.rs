use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{Builder, JoinHandle},
    time::{Duration, Instant},
};
use throne_engine::{Engines, prepare_probe};
use throne_ipc::{Event, Level, Log};
use throne_model::*;
use throne_storage::Store;

type Flag = Arc<AtomicBool>;
type SourceKey = (bool, Id);
const RETRY: Duration = Duration::from_secs(300);
const MAX_DOWNLOADS: usize = 3;

struct Fetch {
    id: u64,
    key: SourceKey,
    cancel: Flag,
    worker: JoinHandle<Result<Fetched>>,
}

struct Install {
    id: u64,
    cancel: Flag,
    worker: JoinHandle<Result<throne_engine::PendingRuleSet>>,
}
enum Fetched {
    Servers(Vec<Profile>, Quota),
    Route(Box<Route>),
}

struct Batch {
    id: u64,
    cancel: Flag,
    queue: VecDeque<Id>,
    running: Vec<(Id, JoinHandle<TestResult>)>,
    kind: TestKind,
    url: Option<Secret>,
    settings: Settings,
    url_results: Vec<(Id, bool)>,
    error: Option<Error>,
}

struct Sweep {
    id: u64,
    selector: Id,
    members: Vec<Id>,
    complete: bool,
    cancel: Flag,
    worker: JoinHandle<Result<Vec<(Id, u32)>>>,
}

#[derive(Default)]
pub(crate) struct Jobs {
    next: u64,
    downloads: Vec<Fetch>,
    install: Option<Install>,
    tests: Option<Batch>,
    sweep: Option<Sweep>,
    attempts: HashMap<SourceKey, Instant>,
}

fn log(message: Log, error: Option<Error>) -> Event {
    Event::Log {
        at: now(),
        level: if error.is_some() {
            Level::Warn
        } else {
            Level::Info
        },
        message,
        code: error,
    }
}

impl Jobs {
    fn id(&mut self) -> Result<u64> {
        self.next = self.next.checked_add(1).ok_or(Error::LimitExceeded)?;
        Ok(self.next)
    }
    pub fn busy(&self) -> bool {
        self.tests.is_some() || self.download_count() != 0 || self.sweep.is_some()
    }

    fn download_count(&self) -> usize {
        self.downloads.len() + usize::from(self.install.is_some())
    }

    pub fn install(
        &mut self,
        engines: &Engines,
        source: RuleSetSource,
        digest: String,
    ) -> Result<u64> {
        RuleSet::managed_file(&digest)?;
        if self.install.is_some() || self.download_count() >= MAX_DOWNLOADS {
            return Err(Error::Busy);
        }
        match &source {
            RuleSetSource::Https(url) => {
                remote_url(&url.0)?;
            }
            RuleSetSource::Base64(data) if data.0.is_empty() || data.0.len() > MAX_DOCUMENT => {
                return Err(Error::LimitExceeded);
            }
            RuleSetSource::Base64(_) => (),
        }
        let id = self.id()?;
        let engines = engines.clone();
        let cancel = Flag::default();
        let flag = cancel.clone();
        let worker = Builder::new()
            .name("rule-set".into())
            .spawn(move || engines.stage_rule_set(source, digest, &flag))
            .map_err(|_| Error::Unavailable)?;
        self.install = Some(Install { id, cancel, worker });
        Ok(id)
    }

    pub fn protect_tests(&self, protected: &mut HashSet<Id>) {
        if let Some(t) = &self.tests {
            protected.extend(t.queue.iter().copied());
            protected.extend(t.running.iter().map(|(id, _)| *id));
            protected.extend(t.url_results.iter().map(|(id, _)| *id));
        }
    }
    pub fn available(&self, route: bool, id: Id) -> Result<()> {
        if self.downloads.iter().any(|f| f.key == (route, id)) {
            return Err(Error::Busy);
        }
        Ok(())
    }
    pub fn allow_profiles(&self, db: &Store, ids: &[Id]) -> Result<()> {
        if self.downloads.iter().any(|f| !f.key.0) {
            for &id in ids {
                self.available(false, db.profile_group(id)?)?;
            }
        }
        Ok(())
    }
    pub fn cancel(&self, id: u64) -> Result<()> {
        let flag = self
            .downloads
            .iter()
            .find(|f| f.id == id)
            .map(|f| &f.cancel)
            .or_else(|| {
                self.install
                    .as_ref()
                    .filter(|f| f.id == id)
                    .map(|f| &f.cancel)
            })
            .or_else(|| {
                self.sweep
                    .as_ref()
                    .filter(|t| t.id == id)
                    .map(|t| &t.cancel)
            })
            .or_else(|| {
                self.tests
                    .as_ref()
                    .filter(|t| t.id == id)
                    .map(|t| &t.cancel)
            })
            .ok_or(Error::NotFound)?;
        flag.store(true, Ordering::Release);
        Ok(())
    }

    pub fn stop_recheck(&self) {
        if let Some(sweep) = &self.sweep {
            sweep.cancel.store(true, Ordering::Release);
        }
    }

    pub fn recheck(
        &mut self,
        task: throne_engine::Recheck,
        selector: Id,
        members: &[Id],
        complete: bool,
    ) -> Result<u64> {
        if self.sweep.is_some() || self.tests.is_some() {
            return Err(Error::Busy);
        }
        let id = self.id()?;
        let cancel = Flag::default();
        let flag = cancel.clone();
        let worker = Builder::new()
            .name("selector-check".into())
            .spawn(move || {
                if flag.load(Ordering::Acquire) {
                    return Err(Error::Cancelled);
                }
                task.run()
            })
            .map_err(|_| Error::Unavailable)?;
        self.sweep = Some(Sweep {
            id,
            selector,
            members: members.to_vec(),
            complete,
            cancel,
            worker,
        });
        Ok(id)
    }
    pub fn refresh(&mut self, db: &Store, route: bool, id: Id) -> Result<u64> {
        if self.download_count() >= MAX_DOWNLOADS {
            return Err(Error::Busy);
        }
        self.available(route, id)?;
        let (source, hwid) = if route {
            (db.get_route(id)?.remote_url.ok_or(Error::InvalidUrl)?, None)
        } else {
            let g = db.get_group(id)?;
            (g.subscription.ok_or(Error::InvalidUrl)?, g.hwid)
        };
        let job = self.id()?;
        let cancel = Flag::default();
        let flag = cancel.clone();
        let worker = Builder::new()
            .name("refresh".into())
            .spawn(move || {
                let data = throne_net::download(&source, hwid.as_ref(), &flag)?;
                if route {
                    Ok(Fetched::Route(Box::new(throne_routing::from_share(
                        &data.data.0,
                    )?)))
                } else {
                    let profiles = throne_subscription::parse_remote(&data.data.0)?;
                    Ok(Fetched::Servers(profiles, data.quota))
                }
            })
            .map_err(|_| Error::Unavailable)?;
        let key = (route, id);
        self.attempts.insert(key, Instant::now());
        self.downloads.push(Fetch {
            id: job,
            key,
            cancel,
            worker,
        });
        Ok(job)
    }
    pub fn automatic(
        &mut self,
        db: &Store,
        settings: &Settings,
        active_route: Option<Id>,
    ) -> Result<()> {
        self.attempts.retain(|_, v| v.elapsed() < RETRY);
        if settings.refresh_minutes == 0 && settings.route_refresh_minutes == 0 {
            return Ok(());
        }
        let mut last_error = None;
        for (route, id) in db.due_sources(
            now(),
            settings.refresh_minutes,
            settings.route_refresh_minutes,
        )? {
            if self.download_count() >= MAX_DOWNLOADS {
                break;
            }
            if (route && active_route == Some(id))
                || self.attempts.contains_key(&(route, id))
                || self.available(route, id).is_err()
            {
                continue;
            }
            if let Err(e) = self.refresh(db, route, id) {
                self.attempts.insert((route, id), Instant::now());
                last_error = Some(e);
            }
        }
        last_error.map_or(Ok(()), Err)
    }

    pub fn test(
        &mut self,
        ids: Vec<Id>,
        kind: TestKind,
        url: Option<Secret>,
        settings: &Settings,
    ) -> Result<u64> {
        if self.tests.is_some() || self.sweep.is_some() {
            return Err(Error::Busy);
        }
        if ids.is_empty() || ids.len() > MAX_PROFILES {
            return Err(Error::LimitExceeded);
        }
        let mut seen = HashSet::with_capacity(ids.len());
        if ids.iter().any(|&id| id < 0 || !seen.insert(id)) {
            return Err(Error::InvalidInput);
        }
        match (&url, kind) {
            (None, TestKind::Tcp | TestKind::Url) => (),
            (Some(_), TestKind::Tcp) => return Err(Error::InvalidInput),
            (Some(u), _) => {
                remote_url(&u.0)?;
            }
            _ => return Err(Error::InvalidUrl),
        }
        let job = self.id()?;
        self.tests = Some(Batch {
            id: job,
            cancel: Flag::default(),
            queue: ids.into(),
            running: Vec::new(),
            kind,
            url,
            settings: settings.clone(),
            url_results: Vec::new(),
            error: None,
        });
        Ok(job)
    }

    pub fn poll(
        &mut self,
        db: &Store,
        engines: &Engines,
        active: &HashSet<Id>,
        active_route: Option<Id>,
    ) -> Vec<Event> {
        let mut events = Vec::new();
        if self
            .install
            .as_ref()
            .is_some_and(|i| i.worker.is_finished())
            && let Some(job) = self.install.take()
        {
            let staged = job.worker.join().unwrap_or(Err(Error::Internal));
            let error = if job.cancel.load(Ordering::Acquire) {
                Some(Error::Cancelled)
            } else {
                staged.and_then(|file| file.publish()).err()
            };
            if error.is_none() {
                events.push(Event::Catalog);
            }
            events.push(log(Log::RuleSet, error));
            events.push(Event::Finished {
                job_id: job.id,
                error,
                changes: None,
            });
        }
        if self.sweep.as_ref().is_some_and(|s| s.worker.is_finished())
            && let Some(s) = self.sweep.take()
        {
            let result = s.worker.join().unwrap_or(Err(Error::Internal));
            let result = if s.cancel.load(Ordering::Acquire) {
                Err(Error::Cancelled)
            } else {
                result.and_then(|delays| {
                    db.record_recheck(s.selector, &s.members, &delays, s.complete)
                })
            };
            let error = match result {
                Ok(results) => {
                    events.extend(results.into_iter().map(|result| Event::Test {
                        job_id: s.id,
                        result,
                    }));
                    events.push(Event::Catalog);
                    None
                }
                Err(e) => Some(e),
            };
            events.push(Event::Finished {
                job_id: s.id,
                error,
                changes: None,
            });
        }
        // Construct the large protection set only when a catalogue mutation is due.
        let mut guard = None;
        for i in (0..self.downloads.len()).rev() {
            if !self.downloads[i].worker.is_finished() {
                continue;
            }
            let Fetch {
                id,
                key: (_, target),
                cancel,
                worker,
            } = self.downloads.swap_remove(i);
            let result = worker
                .join()
                .unwrap_or(Err(Error::Internal))
                .and_then(|fetched| {
                    if cancel.load(Ordering::Acquire) {
                        return Err(Error::Cancelled);
                    }
                    match fetched {
                        Fetched::Servers(items, quota) => {
                            let protected = guard.get_or_insert_with(|| {
                                let mut ids = active.clone();
                                self.protect_tests(&mut ids);
                                ids
                            });
                            db.import(target, items, true, protected, Some(&quota))
                                .map(Some)
                        }
                        Fetched::Route(r) => {
                            if active_route == Some(target) {
                                return Err(Error::Busy);
                            }
                            db.update_remote_route(target, *r)?;
                            Ok(None)
                        }
                    }
                });
            let (changes, error) = match result {
                Ok(changes) => {
                    events.push(Event::Catalog);
                    (changes, None)
                }
                Err(e) => (None, Some(e)),
            };
            events.push(log(Log::Refresh, error));
            events.push(Event::Finished {
                job_id: id,
                error,
                changes,
            });
        }
        if let Some(batch) = self.tests.as_mut()
            && batch.poll(db, engines, &mut events)
        {
            let (error, changes) = if batch.cancel.load(Ordering::Acquire) {
                (Some(Error::Cancelled), None)
            } else if batch.error.is_none() && !batch.url_results.is_empty() {
                match db.prune_tested(&batch.url_results, active) {
                    Ok(diff) => (None, (!diff.removed.is_empty()).then_some(diff)),
                    Err(e) => (Some(e), None),
                }
            } else {
                (batch.error, None)
            };
            events.push(log(Log::Probe, error));
            events.push(Event::Catalog);
            events.push(Event::Finished {
                job_id: batch.id,
                error,
                changes,
            });
            self.tests = None;
        }
        events
    }

    pub fn shutdown(&mut self) {
        if let Some(job) = self.install.take() {
            job.cancel.store(true, Ordering::Release);
        }
        self.stop_recheck();
        if let Some(sweep) = self.sweep.take() {
            let _ = sweep.worker.join();
        }
        for f in &self.downloads {
            f.cancel.store(true, Ordering::Release);
        }
        if let Some(batch) = self.tests.take() {
            batch.cancel.store(true, Ordering::Release);
            // A probe can own child processes. Allow it to terminate and reap
            // them before exiting, even if the UI has gone away.
            for (_, worker) in batch.running {
                let _ = worker.join();
            }
        }
        self.downloads.clear();
    }
}
impl Drop for Jobs {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl Batch {
    fn result(&mut self, db: &Store, result: TestResult, events: &mut Vec<Event>) {
        if let Err(e) = db.save_test(self.kind, &result) {
            self.error = Some(e);
        } else if self.kind == TestKind::Url
            && matches!(result.error, None | Some(Error::Network | Error::Timeout))
        {
            self.url_results
                .push((result.profile_id, result.error.is_none()));
        }
        events.push(Event::Test {
            job_id: self.id,
            result,
        });
    }

    fn poll(&mut self, db: &Store, engines: &Engines, events: &mut Vec<Event>) -> bool {
        if self.cancel.load(Ordering::Acquire) {
            self.queue.clear();
        }
        for idx in (0..self.running.len()).rev() {
            if !self.running[idx].1.is_finished() {
                continue;
            }
            let (id, worker) = self.running.swap_remove(idx);
            let result = worker.join().unwrap_or(TestResult {
                profile_id: id,
                error: Some(Error::Internal),
                ..Default::default()
            });
            self.result(db, result, events);
        }
        let limit = usize::from(self.settings.test_concurrency)
            .min(if self.kind == TestKind::Tcp { 16 } else { 4 });
        // Also cap immediate errors per iteration so a bad list cannot starve IPC.
        for _ in self.running.len()..limit {
            let Some(id) = self.queue.pop_front() else {
                break;
            };
            let flag = self.cancel.clone();
            let engine = engines.clone();
            let run = prepare_probe(db, id, self.kind, self.url.as_ref(), &self.settings).and_then(
                |plan| {
                    Builder::new()
                        .name("probe".into())
                        .spawn(move || plan.run(&engine, &flag))
                        .map_err(|_| Error::Unavailable)
                },
            );
            match run {
                Ok(worker) => self.running.push((id, worker)),
                Err(e) => self.result(
                    db,
                    TestResult {
                        profile_id: id,
                        error: Some(e),
                        ..Default::default()
                    },
                    events,
                ),
            }
        }
        self.queue.is_empty() && self.running.is_empty()
    }
}
