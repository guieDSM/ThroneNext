use crate::{StateDir, os};
use serde::{Deserialize, Serialize};
use throne_model::{Error, Result, Settings, Start};

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Proxy {
    pub connection: String,
    pub flags: u32,
    pub discovery: u32,
    pub pac: String,
    pub server: String,
    pub bypass: String,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) enum Setting {
    Proxy(Proxy),
    Dns {
        guid: [u8; 16],
        ipv6: bool,
        servers: Vec<std::net::IpAddr>,
    },
    #[cfg(target_os = "linux")]
    Desktop {
        schema: String,
        key: String,
        value: String,
    },
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Edit {
    pub before: Setting,
    pub applied: Setting,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub restored: usize,
    pub preserved: usize,
}

trait Backend {
    fn read(&self, key: &Setting) -> Result<Setting>;
    fn write(&self, value: &Setting) -> Result<()>;
    fn notify(&self);
}

struct Native;
impl Backend for Native {
    fn read(&self, key: &Setting) -> Result<Setting> {
        os::read(key)
    }
    fn write(&self, value: &Setting) -> Result<()> {
        os::write(value)
    }
    fn notify(&self) {
        os::notify_proxy()
    }
}

fn restore(dir: &StateDir, api: &impl Backend) -> Result<Recovery> {
    if !dir.pending()? {
        return Ok(Recovery::default());
    }
    let changes: Vec<Edit> = dir
        .vault()
        .open("system-network", 0, &dir.journal()?)
        .map_err(|_| Error::RecoveryRequired)?;
    if changes.is_empty() || changes.len() > 256 {
        return Err(Error::RecoveryRequired);
    }
    let mut report = Recovery::default();
    let count = changes.len();
    let mut unresolved = Vec::new();
    for edit in changes.into_iter().rev() {
        match api.read(&edit.applied) {
            Ok(value) if value == edit.before => (),
            Ok(value) if value == edit.applied => {
                if api.write(&edit.before).is_ok()
                    && api.read(&edit.before).is_ok_and(|v| v == edit.before)
                {
                    report.restored += 1;
                } else {
                    unresolved.push(edit);
                }
            }
            Ok(_) => report.preserved += 1,
            Err(_) => unresolved.push(edit),
        }
    }
    if report.restored != 0 {
        api.notify();
    }
    if !unresolved.is_empty() {
        if unresolved.len() != count {
            // A later retry must never claim a setting already restored or
            // released to its new owner by this pass.
            unresolved.reverse();
            save(dir, &unresolved, true).map_err(|_| Error::RecoveryRequired)?;
        }
        return Err(Error::RecoveryRequired);
    }
    dir.clear_journal()?;
    Ok(report)
}

fn save(dir: &StateDir, edits: &[Edit], replace: bool) -> Result<()> {
    let bytes = dir.vault().seal("system-network", 0, edits)?;
    dir.save_journal(&bytes, replace)
}

fn commit(dir: &StateDir, api: &impl Backend, changes: &[Edit]) -> Result<()> {
    if changes.is_empty() {
        return Ok(());
    }
    if changes.len() > 256 {
        return Err(Error::LimitExceeded);
    }
    if dir.pending()? {
        return Err(Error::RecoveryRequired);
    }
    let result = changes.iter().enumerate().try_for_each(|(index, edit)| {
        if api.read(&edit.before)? != edit.before {
            return Err(Error::Conflict);
        }
        // Record only the prefix for which writes are about to be attempted.
        // Another application may already have set a later adapter to exactly
        // our intended value. Rolling back the full plan would erase that edit.
        save(dir, &changes[..=index], index != 0)?;
        api.write(&edit.applied)?;
        if api.read(&edit.applied)? != edit.applied {
            return Err(Error::Unavailable);
        }
        Ok(())
    });
    if let Err(e) = result {
        restore(dir, api).map_err(|_| Error::RecoveryRequired)?;
        return Err(e);
    }
    api.notify();
    Ok(())
}

pub struct NetworkPlan {
    dir: StateDir,
    _lease: os::Lock,
    changes: Vec<Edit>,
}
pub struct Network {
    dir: StateDir,
    lease: Option<os::Lock>,
}

impl Network {
    pub fn new(dir: StateDir) -> Self {
        Self { dir, lease: None }
    }
    pub fn pending(&self) -> bool {
        self.dir.pending().unwrap_or(true)
    }

    /// Snapshot the physical adapter before a TUN can change the default route.
    pub fn plan(
        &self,
        start: &Start,
        settings: &Settings,
        port: Option<u16>,
    ) -> Result<Option<NetworkPlan>> {
        if !start.system_dns && !start.system_proxy {
            return Ok(None);
        }
        if self.lease.is_some() {
            return Err(Error::Busy);
        }
        if self.pending() {
            return Err(Error::RecoveryRequired);
        }
        let lease = os::Lock::acquire()?;
        let mut changes = Vec::new();
        if start.system_proxy {
            let port = port.ok_or(Error::InvalidConfig)?;
            if port == 0
                || !settings.mixed_enabled
                || settings.mixed_auth.is_some()
                || settings.bypass.len() > 128
                || settings.bypass.iter().any(|s| {
                    s.is_empty()
                        || s.len() > 253
                        || (s != "<local>"
                            && !s
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b"-*.[]:".contains(&c)))
                })
            {
                return Err(Error::InvalidConfig);
            }
            changes.extend(os::proxy_plan(port, &settings.bypass)?);
        }
        if start.system_dns {
            if settings.dns.listen_port != Some(53) {
                return Err(Error::InvalidConfig);
            }
            if !os::privileged() {
                return Err(Error::PermissionDenied);
            }
            changes.extend(os::dns_plan()?);
        }
        changes.retain(|e| e.before != e.applied);
        Ok(Some(NetworkPlan {
            dir: self.dir.clone(),
            _lease: lease,
            changes,
        }))
    }

    /// Call only after engine readiness. The durable journal precedes the first write.
    pub fn apply(&mut self, plan: NetworkPlan) -> Result<()> {
        if self.lease.is_some() || plan.dir.base() != self.dir.base() {
            return Err(Error::Conflict);
        }
        if self.pending() {
            return Err(Error::RecoveryRequired);
        }
        self.lease = Some(plan._lease);
        let result = commit(&self.dir, &Native, &plan.changes);
        if result.is_err() && !self.pending() {
            self.lease = None;
        }
        result
    }

    pub fn recover(&mut self) -> Result<Recovery> {
        if !self.dir.pending()? {
            self.lease = None;
            return Ok(Recovery::default());
        }
        if self.lease.is_none() {
            self.lease = Some(os::Lock::acquire()?);
        }
        let result = restore(&self.dir, &Native);
        if result.is_ok() {
            self.lease = None;
        }
        result
    }
}
impl Drop for Network {
    fn drop(&mut self) {
        if self.lease.is_some() {
            let _ = self.recover();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::{Cell, RefCell},
        collections::HashMap,
    };
    struct Fake {
        values: RefCell<HashMap<String, Setting>>,
        fail: Cell<Option<usize>>,
        count: Cell<usize>,
        dir: StateDir,
    }
    impl Backend for Fake {
        fn read(&self, key: &Setting) -> Result<Setting> {
            let Setting::Proxy(p) = key else {
                return Err(Error::Internal);
            };
            self.values
                .borrow()
                .get(&p.connection)
                .cloned()
                .ok_or(Error::NotFound)
        }
        fn write(&self, value: &Setting) -> Result<()> {
            assert!(self.dir.pending().unwrap());
            let n = self.count.get() + 1;
            self.count.set(n);
            if self.fail.get() == Some(n) {
                return Err(Error::Io);
            }
            let Setting::Proxy(p) = value else {
                return Err(Error::Internal);
            };
            self.values
                .borrow_mut()
                .insert(p.connection.clone(), value.clone());
            Ok(())
        }
        fn notify(&self) {}
    }

    fn setting(key: &str, server: &str) -> Setting {
        Setting::Proxy(Proxy {
            connection: key.into(),
            flags: 3,
            discovery: 0,
            pac: "test://fixture".into(),
            server: server.into(),
            bypass: "localhost".into(),
        })
    }
    fn setup(path: &std::path::Path) -> (Fake, Vec<Edit>) {
        let dir = StateDir::open(path).unwrap();
        let mut values = HashMap::new();
        let mut changes = Vec::new();
        for name in ["", "ras"] {
            let before = setting(name, "prior");
            values.insert(name.into(), before.clone());
            changes.push(Edit {
                before,
                applied: setting(name, "local"),
            });
        }
        (
            Fake {
                dir,
                values: RefCell::new(values),
                fail: Cell::new(None),
                count: Cell::new(0),
            },
            changes,
        )
    }

    #[test]
    fn interrupted_commit_recovers_the_durable_prefix_after_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let (api, changes) = setup(temp.path());
        save(&api.dir, &changes[..1], false).unwrap();
        api.write(&changes[0].applied).unwrap();
        // Only the LAN write was staged. RAS has the same endpoint independently.
        let mut values = api.values.into_inner();
        values.insert("ras".into(), changes[1].applied.clone());
        drop(api.dir);
        let (after, _) = setup(temp.path());
        after.values.replace(values);
        assert_eq!(restore(&after.dir, &after).unwrap().restored, 1);
        assert!(after.read(&changes[0].before).unwrap() == changes[0].before);
        assert!(after.read(&changes[1].before).unwrap() == changes[1].applied);
        assert!(!after.dir.pending().unwrap());
    }

    #[test]
    fn failed_second_write_restores_first() {
        let temp = tempfile::tempdir().unwrap();
        let (api, changes) = setup(temp.path());
        api.fail.set(Some(2));
        assert_eq!(commit(&api.dir, &api, &changes), Err(Error::Io));
        assert!(api.read(&changes[0].before).unwrap() == changes[0].before);
        assert!(!api.dir.pending().unwrap());
    }
    #[test]
    fn changed_before_apply_is_never_claimed_during_rollback() {
        for index in 0..=1 {
            let temp = tempfile::tempdir().unwrap();
            let (api, changes) = setup(temp.path());
            let key = ["", "ras"][index];
            api.values
                .borrow_mut()
                .insert(key.into(), changes[index].applied.clone());
            assert_eq!(commit(&api.dir, &api, &changes), Err(Error::Conflict));
            assert_eq!(api.count.get(), index * 2);
            assert!(api.read(&changes[index].applied).unwrap() == changes[index].applied);
            assert!(!api.dir.pending().unwrap());
        }
    }

    #[test]
    fn retry_does_not_overwrite_released_adapter() {
        let temp = tempfile::tempdir().unwrap();
        let (api, changes) = setup(temp.path());
        commit(&api.dir, &api, &changes).unwrap();
        api.fail.set(Some(4));
        assert_eq!(restore(&api.dir, &api), Err(Error::RecoveryRequired));
        assert!(api.read(&changes[1].before).unwrap() == changes[1].before);
        api.values
            .borrow_mut()
            .insert("ras".into(), changes[1].applied.clone());
        assert_eq!(restore(&api.dir, &api).unwrap().restored, 1);
        assert!(api.read(&changes[1].applied).unwrap() == changes[1].applied);
    }

    #[test]
    fn stale_journal_preserves_external_edits_and_retries() {
        let temp = tempfile::tempdir().unwrap();
        let (api, changes) = setup(temp.path());
        commit(&api.dir, &api, &changes).unwrap();
        assert!(
            !api.dir
                .journal()
                .unwrap()
                .windows(7)
                .any(|s| s == b"fixture")
        );
        api.values
            .borrow_mut()
            .insert("ras".into(), setting("ras", "admin"));
        api.fail.set(Some(3));
        assert_eq!(restore(&api.dir, &api), Err(Error::RecoveryRequired));
        assert!(api.dir.pending().unwrap());
        assert_eq!(
            restore(&api.dir, &api).unwrap(),
            Recovery {
                restored: 1,
                preserved: 0
            }
        );
        assert!(api.read(&changes[1].before).unwrap() == setting("ras", "admin"));
        assert_eq!(restore(&api.dir, &api).unwrap(), Recovery::default());
    }
    #[test]
    fn corrupted_journal_is_retained_without_writes() {
        let temp = tempfile::tempdir().unwrap();
        let (api, _) = setup(temp.path());
        api.dir.save_journal(b"bad", false).unwrap();
        assert_eq!(restore(&api.dir, &api), Err(Error::RecoveryRequired));
        assert!(api.dir.pending().unwrap());
        assert_eq!(api.count.get(), 0);
    }
}
