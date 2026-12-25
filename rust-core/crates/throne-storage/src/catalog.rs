use crate::{DbResultExt, Store, batch, require_row};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use throne_config::{Catalog, endpoint, normalize, protocol, validate_group};
use throne_model::*;
use throne_routing as routing;
use zeroize::Zeroizing;

const MAX_GROUPS: usize = 2048;
const MAX_ROUTES: usize = 1024;

impl Catalog for Store {
    fn profile(&self, id: Id) -> Result<(Id, Profile)> {
        self.get_profile(id)
    }
    fn group(&self, id: Id) -> Result<Group> {
        self.get_group(id)
    }
    fn members(&self, id: Id) -> Result<Vec<ProfileInfo>> {
        self.page(id, 0, MAX_PROFILES)
    }
}

impl Store {
    pub fn groups(&self) -> Result<Vec<GroupInfo>> {
        let mut query=self.db.prepare_cached("SELECT g.id,g.name,archived,subscribed,last_update,quota,
            (SELECT count(*) FROM profiles WHERE gid=g.id) FROM groups g ORDER BY position,id LIMIT 2049").db()?;
        let mut rows = query.query([]).db()?;
        let mut result = Vec::new();
        while let Some(row) = rows.next().db()? {
            if result.len() >= MAX_GROUPS {
                return Err(Error::LimitExceeded);
            }
            result.push(GroupInfo {
                id: row.get(0).db()?,
                name: row.get(1).db()?,
                archived: row.get(2).db()?,
                subscribed: row.get(3).db()?,
                last_update: row.get(4).db()?,
                quota: serde_json::from_str(&row.get::<_, String>(5).db()?)
                    .map_err(|_| Error::Storage)?,
                count: row.get(6).db()?,
            });
        }
        Ok(result)
    }
    pub fn get_group(&self, id: Id) -> Result<Group> {
        let body: Vec<u8> = self
            .db
            .query_row("SELECT body FROM groups WHERE id=?", [id], |r| r.get(0))
            .db()?;
        let group = self.vault.open("groups", id, &body)?;
        validate_group(&group)?;
        Ok(group)
    }
    pub fn save_group(&self, id: Option<Id>, g: &Group) -> Result<Id> {
        self.atomic(|| self.put_group(id, g, false))
    }

    pub(super) fn put_group(&self, id: Option<Id>, g: &Group, migrating: bool) -> Result<Id> {
        validate_group(g)?;
        let update = id.is_some() && !migrating;
        let id = if update {
            let id = id.ok_or(Error::Internal)?;
            let old = self.get_group(id)?;
            if old.subscription != g.subscription {
                self.db
                    .execute(
                        "UPDATE groups SET last_update=0,quota='{}' WHERE id=?",
                        [id],
                    )
                    .db()?;
            }
            id
        } else {
            require_created(self.db.execute("INSERT INTO groups(id,name,position) SELECT ?,?,COALESCE(MAX(position)+1,0) FROM groups HAVING COUNT(*)<2048",
                params![id,g.name]).db()?)?;
            self.db.last_insert_rowid()
        };
        let body = self.vault.seal("groups", id, g)?;
        self.db
            .execute(
                "UPDATE groups SET name=?,archived=?,subscribed=?,skip_auto=?,body=? WHERE id=?",
                params![
                    g.name,
                    g.archived,
                    g.subscription.is_some(),
                    g.skip_auto_update,
                    body,
                    id
                ],
            )
            .db()?;
        self.db
            .execute("DELETE FROM group_refs WHERE owner=?", [id])
            .db()?;
        for target in g.front.iter().chain(&g.landing) {
            if matches!(
                self.get_profile(*target)?.1.kind,
                Protocol::Chain | Protocol::Autoselector
            ) {
                return Err(Error::InvalidProfile);
            }
            self.db
                .execute("INSERT INTO group_refs VALUES(?,?)", [id, *target])
                .db()?;
        }
        Ok(id)
    }

    pub fn delete_group(&self, id: Id) -> Result<()> {
        self.atomic(|| {
            let exists: bool = self
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM groups WHERE id=?)",
                    [id],
                    |r| r.get(0),
                )
                .db()?;
            if !exists {
                return Err(Error::NotFound);
            }
            let has_profiles: bool = self
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM profiles WHERE gid=?)",
                    [id],
                    |r| r.get(0),
                )
                .db()?;
            if has_profiles {
                return Err(Error::Conflict);
            }
            let group_count: i64 = self
                .db
                .query_row("SELECT COUNT(*) FROM groups", [], |r| r.get(0))
                .db()?;
            if group_count <= 1 {
                return Err(Error::Conflict);
            }
            require_row(
                self.db
                    .execute("DELETE FROM groups WHERE id=?", [id])
                    .db()?,
            )
        })
    }

    pub fn order_groups(&self, ids: &[Id]) -> Result<()> {
        batch(ids)?;
        self.atomic(|| {
            if self
                .db
                .query_row("SELECT COUNT(*) FROM groups", [], |r| r.get::<_, usize>(0))
                .db()?
                != ids.len()
            {
                return Err(Error::Conflict);
            }
            let mut st = self
                .db
                .prepare_cached("UPDATE groups SET position=? WHERE id=?")
                .db()?;
            for (i, id) in ids.iter().enumerate() {
                require_row(st.execute(params![i, id]).db()?)?;
            }
            Ok(())
        })
    }

    pub fn profiles(&self, gid: Id, offset: u32, limit: u16) -> Result<Vec<ProfileInfo>> {
        if !(1..=500).contains(&limit) {
            return Err(Error::LimitExceeded);
        }
        self.page(gid, offset, limit.into())
    }
    fn page(&self, gid: Id, offset: u32, limit: usize) -> Result<Vec<ProfileInfo>> {
        let mut st=self.db.prepare_cached("SELECT id,name,kind,server,port,latency_ms,latency_at,upload,download,
            country,exit_ip,download_bps,upload_bps FROM profiles WHERE gid=? ORDER BY position,id LIMIT ? OFFSET ?").db()?;
        let mut cursor = st.query(params![gid, limit, offset]).db()?;
        let mut result = Vec::new();
        while let Some(row) = cursor.next().db()? {
            result.push(ProfileInfo {
                id: row.get(0).db()?,
                group_id: gid,
                name: row.get(1).db()?,
                kind: protocol(&row.get::<_, String>(2).db()?)?,
                server: row.get(3).db()?,
                port: row.get(4).db()?,
                latency_ms: row.get(5).db()?,
                latency_at: row.get(6).db()?,
                upload: row.get(7).db()?,
                download: row.get(8).db()?,
                country: row.get(9).db()?,
                exit_ip: row.get(10).db()?,
                download_bps: row.get(11).db()?,
                upload_bps: row.get(12).db()?,
            });
        }
        Ok(result)
    }

    pub fn profile_group(&self, id: Id) -> Result<Id> {
        self.db
            .prepare_cached("SELECT gid FROM profiles WHERE id=?")
            .db()?
            .query_row([id], |r| r.get(0))
            .db()
    }
    pub fn get_profile(&self, id: Id) -> Result<(Id, Profile)> {
        let (gid, data): (Id, Vec<u8>) = self
            .db
            .prepare_cached("SELECT gid,body FROM profiles WHERE id=?")
            .db()?
            .query_row([id], |row| Ok((row.get(0)?, row.get(1)?)))
            .db()?;
        let mut p = self.vault.open("profiles", id, &data)?;
        normalize(&mut p)?;
        Ok((gid, p))
    }

    pub fn save_profile(&self, id: Option<Id>, gid: Id, mut p: Profile) -> Result<Id> {
        self.atomic(|| {
            if id.is_none() {
                self.ensure_space(gid, 1)?;
            }
            self.put_profile(id, gid, &mut p, false)
        })
    }

    fn ensure_space(&self, gid: Id, additional: usize) -> Result<()> {
        let count: usize = self
            .db
            .query_row("SELECT COUNT(*) FROM profiles WHERE gid=?", [gid], |r| {
                r.get(0)
            })
            .db()?;
        if count.saturating_add(additional) > MAX_PROFILES {
            return Err(Error::LimitExceeded);
        }
        Ok(())
    }

    pub(super) fn put_profile(
        &self,
        id: Option<Id>,
        gid: Id,
        p: &mut Profile,
        migrating: bool,
    ) -> Result<Id> {
        normalize(p)?;
        let kind = p.kind.as_str();
        let (server, port) = endpoint(p).unzip();
        let id = if let Some(id) = id.filter(|_| !migrating) {
            if p.kind != Protocol::Wireguard
                && self
                    .db
                    .query_row("SELECT EXISTS(SELECT 1 FROM warp WHERE id=?)", [id], |r| {
                        r.get::<_, bool>(0)
                    })
                    .db()?
            {
                return Err(Error::Conflict);
            }
            require_row(
                self.db
                    .prepare_cached(
                        "UPDATE profiles SET name=?,kind=?,server=?,port=? WHERE id=? AND gid=?",
                    )
                    .db()?
                    .execute(params![p.name, kind, server, port, id, gid])
                    .db()?,
            )?;
            self.db
                .prepare_cached("DELETE FROM chain_refs WHERE owner=?")
                .db()?
                .execute([id])
                .db()?;
            self.db
                .prepare_cached("DELETE FROM selector_refs WHERE owner=?")
                .db()?
                .execute([id])
                .db()?;
            id
        } else {
            self.db.prepare_cached("INSERT INTO profiles(id,gid,position,name,kind,server,port)
                VALUES(?1,?2,COALESCE((SELECT max(position)+1 FROM profiles WHERE gid=?2),0),?3,?4,?5,?6)").db()?
                .execute(params![id,gid,p.name,kind,server,port]).db()?;
            self.db.last_insert_rowid()
        };
        let data = self.vault.seal("profiles", id, p)?;
        self.db
            .prepare_cached("UPDATE profiles SET body=? WHERE id=?")
            .db()?
            .execute(params![data, id])
            .db()?;
        if p.kind == Protocol::Chain {
            for hop in p.settings["list"].as_array().ok_or(Error::InvalidProfile)? {
                let target = hop.as_i64().ok_or(Error::InvalidProfile)?;
                if !migrating
                    && matches!(
                        self.get_profile(target)?.1.kind,
                        Protocol::Chain | Protocol::Autoselector
                    )
                {
                    return Err(Error::InvalidProfile);
                }
                self.db
                    .execute("INSERT INTO chain_refs VALUES(?,?)", [id, target])
                    .db()?;
            }
        } else if p.kind == Protocol::Autoselector {
            self.db
                .execute(
                    "INSERT INTO selector_refs VALUES(?,?)",
                    [id, p.settings["gid"].as_i64().ok_or(Error::InvalidProfile)?],
                )
                .db()?;
        }
        if !migrating
            && matches!(p.kind, Protocol::Chain | Protocol::Autoselector)
            && self
                .db
                .query_row(
                    "SELECT 1 FROM chain_refs WHERE target=?1 UNION ALL SELECT 1 FROM group_refs WHERE target=?1 LIMIT 1",
                    [id],
                    |_| Ok(()),
                )
                .optional()
                .db()?
                .is_some()
        {
            return Err(Error::Conflict);
        }
        Ok(id)
    }

    pub fn copy_profiles(&self, ids: &[Id], group: Id) -> Result<Changes> {
        batch(ids)?;
        self.atomic(|| {
            self.ensure_space(group, ids.len())?;
            let mut result = Changes::default();
            let mut remaining = MAX_FRAME;
            for &id in ids {
                let (_, mut p) = self.get_profile(id)?;
                let bytes = json_size(&p).map_err(|_| Error::InvalidProfile)?;
                remaining = remaining.checked_sub(bytes).ok_or(Error::LimitExceeded)?;
                result
                    .added
                    .push(self.put_profile(None, group, &mut p, false)?);
            }
            Ok(result)
        })
    }
    /// Automatic URL-test cleanup only considers this completed batch. A
    /// group-wide outage or a missing program cannot empty the catalogue.
    pub fn prune_tested(&self, results: &[(Id, bool)], active: &HashSet<Id>) -> Result<Changes> {
        if results.len() > MAX_PROFILES {
            return Err(Error::LimitExceeded);
        }
        let mut available = HashSet::new();
        let mut disabled = HashSet::new();
        let mut failed = Vec::new();
        let mut seen = HashSet::new();
        let mut find = self
            .db
            .prepare_cached("SELECT gid FROM profiles WHERE id=?")
            .db()?;
        for &(id, success) in results {
            if !seen.insert(id) {
                return Err(Error::InvalidInput);
            }
            let gid = find.query_row([id], |r| r.get::<_, Id>(0)).db()?;
            if success {
                if !available.contains(&gid) && !disabled.contains(&gid) {
                    if self.get_group(gid)?.auto_clear_unavailable {
                        available.insert(gid);
                    } else {
                        disabled.insert(gid);
                    }
                }
            } else if !active.contains(&id) {
                failed.push((gid, id));
            }
        }
        let mut changes = Changes::default();
        if !available.is_empty() && !failed.is_empty() {
            let mut pins = HashSet::new();
            let mut q = self
                .db
                .prepare_cached("SELECT owner FROM selector_refs WHERE target=?")
                .db()?;
            for gid in &available {
                let mut selectors = q.query([gid]).db()?;
                while let Some(row) = selectors.next().db()? {
                    let (_, p) = self.get_profile(row.get(0).db()?)?;
                    if let Some(id) = p.settings["pinned_id"].as_i64() {
                        pins.insert(id);
                    }
                }
            }
            self.atomic(|| {
                let mut stmt = self
                    .db
                    .prepare_cached(
                        "DELETE FROM profiles WHERE id=?1 AND gid=?2 AND latency_ms<0
                    AND kind NOT IN ('chain','autoselector')
                    AND NOT EXISTS(SELECT 1 FROM route_refs WHERE target=?1)
                    AND NOT EXISTS(SELECT 1 FROM group_refs WHERE target=?1)
                    AND NOT EXISTS(SELECT 1 FROM chain_refs WHERE target=?1)
                    AND NOT EXISTS(SELECT 1 FROM warp WHERE id=?1)",
                    )
                    .db()?;
                for (gid, id) in failed {
                    if available.contains(&gid)
                        && !pins.contains(&id)
                        && stmt.execute(params![id, gid]).db()? == 1
                    {
                        changes.removed.push(id);
                    }
                }
                Ok(())
            })?;
        }
        changes.unchanged = (results.len() - changes.removed.len()) as u32;
        Ok(changes)
    }

    pub fn prune(&self, group: Id, unavailable: bool, protected: &HashSet<Id>) -> Result<Changes> {
        self.get_group(group)?;
        let mut seen = HashSet::new();
        let mut changes = Changes::default();
        for item in self.members(group)? {
            let remove = if unavailable {
                item.latency_ms.is_some_and(|v| v < 0)
            } else {
                !seen.insert(identity(&self.get_profile(item.id)?.1)?)
            };
            if remove && !protected.contains(&item.id) {
                changes.removed.push(item.id);
            } else {
                changes.unchanged += 1;
            }
        }
        if !changes.removed.is_empty() {
            self.delete_profiles(&changes.removed)?;
        }
        Ok(changes)
    }

    pub fn delete_profiles(&self, ids: &[Id]) -> Result<()> {
        batch(ids)?;
        self.atomic(|| {
            let mut st = self
                .db
                .prepare_cached("DELETE FROM profiles WHERE id=?")
                .db()?;
            for id in ids {
                require_row(st.execute([id]).db()?)?;
            }
            Ok(())
        })
    }

    pub fn move_profiles(&self, ids: &[Id], gid: Id) -> Result<()> {
        batch(ids)?;
        self.atomic(|| {
            let mut st = self
                .db
                .prepare_cached(
                    "UPDATE profiles SET gid=?1,position=COALESCE(
                (SELECT MAX(position)+1 FROM profiles WHERE gid=?1),0) WHERE id=?2",
                )
                .db()?;
            for id in ids {
                require_row(st.execute([gid, *id]).db()?)?;
            }
            self.ensure_space(gid, 0)
        })
    }

    pub fn order_profiles(&self, ids: &[Id], gid: Id) -> Result<()> {
        batch(ids)?;
        self.atomic(|| self.order(ids, gid))
    }

    fn order(&self, ids: &[Id], gid: Id) -> Result<()> {
        if self
            .db
            .query_row("SELECT COUNT(*) FROM profiles WHERE gid=?", [gid], |r| {
                r.get::<_, usize>(0)
            })
            .db()?
            != ids.len()
        {
            return Err(Error::Conflict);
        }
        let mut st = self
            .db
            .prepare_cached("UPDATE profiles SET position=? WHERE id=? AND gid=?")
            .db()?;
        for (i, id) in ids.iter().enumerate() {
            require_row(st.execute(params![i, id, gid]).db()?)?;
        }
        Ok(())
    }

    /// Match exact settings first, then a unique name and endpoint for rotated
    /// credentials. Keep stable IDs and counters, or roll back the entire diff.
    pub fn import(
        &self,
        gid: Id,
        mut incoming: Vec<Profile>,
        replace: bool,
        protected: &HashSet<Id>,
        usage: Option<&Quota>,
    ) -> Result<Changes> {
        if incoming.is_empty() || incoming.len() > MAX_PROFILES {
            return Err(Error::InvalidSubscription);
        }
        let g = self.get_group(gid)?;
        if usage.is_some() && (g.subscription.is_none() || !replace) {
            return Err(Error::Conflict);
        }
        let mut exact = HashMap::new();
        let mut by_name = HashMap::new();
        let mut existing = HashSet::new();
        for info in self.members(gid)? {
            let (_, p) = self.get_profile(info.id)?;
            let key = identity(&p)?;
            exact.entry(key).or_insert((info.id, p.name.clone()));
            by_name
                .entry(name_key(&p))
                .and_modify(|slot| *slot = None)
                .or_insert(Some(info.id));
            existing.insert(info.id);
        }
        let mut seen = HashSet::new();
        let mut planned = Vec::with_capacity(incoming.len());
        let mut size = 0;
        for mut p in incoming.drain(..) {
            normalize(&mut p)?;
            size += json_size(&p).map_err(|_| Error::InvalidProfile)?;
            if size > MAX_FRAME {
                return Err(Error::LimitExceeded);
            }
            let key = identity(&p)?;
            if !seen.insert(key) {
                continue;
            }
            let matched = exact
                .get(&key)
                .map(|(id, name)| (*id, replace && name != &p.name));
            if let Some((id, _)) = matched {
                existing.remove(&id);
            }
            planned.push((p, matched));
        }
        self.atomic(|| {
            let mut diff = Changes::default();
            let mut order = Vec::with_capacity(planned.len());
            for (mut p, matched) in planned {
                let matched = matched.or_else(|| {
                    if !replace {
                        return None;
                    }
                    let id = by_name.get(&name_key(&p)).copied().flatten()?;
                    existing.remove(&id).then_some((id, true))
                });
                let id = match matched {
                    Some((id, false)) => {
                        diff.unchanged += 1;
                        id
                    }
                    Some((id, true)) => {
                        if protected.contains(&id) {
                            return Err(Error::Busy);
                        }
                        self.put_profile(Some(id), gid, &mut p, false)?;
                        diff.updated.push(id);
                        id
                    }
                    None => {
                        let id = self.put_profile(None, gid, &mut p, false)?;
                        diff.added.push(id);
                        id
                    }
                };
                order.push(id);
            }
            if replace {
                let mut delete = self
                    .db
                    .prepare_cached("DELETE FROM profiles WHERE id=?")
                    .db()?;
                for id in existing {
                    if protected.contains(&id) {
                        return Err(Error::Busy);
                    }
                    require_row(delete.execute([id]).db()?)?;
                    diff.removed.push(id);
                }
                diff.removed.sort_unstable();
                self.order(&order, gid)?;
            }
            self.ensure_space(gid, 0)?;
            if let Some(q) = usage {
                self.db
                    .execute(
                        "UPDATE groups SET quota=?,last_update=? WHERE id=?",
                        params![
                            serde_json::to_string(q).map_err(|_| Error::Storage)?,
                            now(),
                            gid
                        ],
                    )
                    .db()?;
            }
            Ok(diff)
        })
    }

    pub fn lookup(&self, name: &str) -> Result<Id> {
        text(name, 256)?;
        let mut st = self
            .db
            .prepare_cached("SELECT id FROM profiles WHERE name=? LIMIT 2")
            .db()?;
        let mut rows = st.query([name]).db()?;
        let first = rows.next().db()?.ok_or(Error::NotFound)?.get(0).db()?;
        if rows.next().db()?.is_some() {
            return Err(Error::Conflict);
        }
        Ok(first)
    }

    pub fn importable_route(&self, input: &str) -> Result<Route> {
        let route = routing::from_share_named(input, |name| self.lookup(name))?;
        for id in routing::references(&route) {
            self.profile_group(id)?;
        }
        Ok(route)
    }

    pub fn export_route(&self, id: Id, link: bool) -> Result<Secret> {
        let content = routing::to_share_named(&self.get_route(id)?, link, |id| {
            let name = self.get_profile(id)?.1.name;
            if self.lookup(&name)? != id {
                return Err(Error::Conflict);
            }
            Ok(name)
        })?;
        Ok(Secret(content))
    }

    pub fn routes(&self) -> Result<Vec<RouteInfo>> {
        let mut query=self.db.prepare_cached("SELECT id,name,rule_count,raw,remote,last_update FROM routes ORDER BY id LIMIT 1025").db()?;
        let rows = query
            .query_map([], |r| {
                Ok(RouteInfo {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    count: r.get(2)?,
                    raw: r.get(3)?,
                    remote: r.get(4)?,
                    last_update: r.get(5)?,
                })
            })
            .db()?
            .collect::<rusqlite::Result<Vec<_>>>()
            .db()?;
        if rows.len() > MAX_ROUTES {
            return Err(Error::LimitExceeded);
        }
        Ok(rows)
    }

    pub fn get_route(&self, id: Id) -> Result<Route> {
        let data: Vec<u8> = self
            .db
            .query_row("SELECT body FROM routes WHERE id=?", [id], |r| r.get(0))
            .db()?;
        let mut route = self.vault.open("routes", id, &data)?;
        routing::normalize(&mut route)?;
        Ok(route)
    }

    pub fn save_route(&self, id: Option<Id>, r: &Route) -> Result<Id> {
        self.atomic(|| self.put_route(id, r, false))
    }

    pub(super) fn put_route(&self, id: Option<Id>, r: &Route, migrating: bool) -> Result<Id> {
        let mut r = r.clone();
        routing::normalize(&mut r)?;
        let id = if let Some(id) = id.filter(|_| !migrating) {
            if self.get_route(id)?.remote_url != r.remote_url {
                self.db
                    .execute("UPDATE routes SET last_update=0 WHERE id=?", [id])
                    .db()?;
            }
            self.db
                .execute("DELETE FROM route_refs WHERE owner=?", [id])
                .db()?;
            id
        } else {
            require_created(self.db.execute("INSERT INTO routes(id,name) SELECT ?,? WHERE (SELECT COUNT(*) FROM routes)<1024",params![id,r.name]).db()?)?;
            self.db.last_insert_rowid()
        };
        for target in routing::references(&r) {
            self.db
                .execute("INSERT INTO route_refs VALUES(?,?)", [id, target])
                .db()?;
        }
        let data = self.vault.seal("routes", id, &r)?;
        if data.len() > MAX_DOCUMENT {
            return Err(Error::LimitExceeded);
        }
        self.db.execute("UPDATE routes SET name=?,raw=?,remote=?,auto_update=?,rule_count=?,body=? WHERE id=?",
            params![r.name,r.raw,r.remote_url.is_some(),r.auto_update,r.rules.len(),data,id]).db()?;
        Ok(id)
    }

    pub fn update_remote_route(&self, id: Id, mut fetched: Route) -> Result<()> {
        if fetched.raw || !routing::references(&fetched).is_empty() {
            return Err(Error::InvalidRoute);
        }
        self.atomic(|| {
            let old = self.get_route(id)?;
            if old.remote_url.is_none() {
                return Err(Error::Conflict);
            }
            // A remote document can refer to locally approved tags but
            // cannot change a file binding or introduce a download source.
            for set in &mut fetched.rule_set {
                let local = old
                    .rule_set
                    .iter()
                    .find(|other| other.tag == set.tag)
                    .ok_or(Error::InvalidRoute)?;
                if local.file.is_empty() || (set.origin.is_some() && set.origin != local.origin) {
                    return Err(Error::InvalidRoute);
                }
                set.clone_from(local);
            }
            fetched.name = old.name;
            fetched.remote_url = old.remote_url;
            fetched.auto_update = old.auto_update;
            self.put_route(Some(id), &fetched, false)?;
            self.db
                .execute("UPDATE routes SET last_update=? WHERE id=?", [now(), id])
                .db()?;
            Ok(())
        })
    }

    pub fn exceptions(&self, ids: &[Id], lines: &[String], remove: bool) -> Result<()> {
        batch(ids)?;
        if ids.len() > 64 {
            return Err(Error::LimitExceeded);
        }
        self.atomic(|| {
            for &id in ids {
                let mut r = self.get_route(id)?;
                if routing::apply_exceptions(&mut r, lines, remove)? > 0 {
                    self.put_route(Some(id), &r, false)?;
                }
            }
            Ok(())
        })
    }

    pub fn delete_route(&self, id: Id) -> Result<()> {
        require_row(
            self.db
                .execute("DELETE FROM routes WHERE id=?", [id])
                .db()?,
        )
    }

    pub fn due_sources(&self, at: i64, groups: u32, routes: u32) -> Result<Vec<(bool, Id)>> {
        let cutoff =
            |minutes: u32| (minutes > 0).then(|| at.saturating_sub(i64::from(minutes) * 60));
        let mut q=self.db.prepare_cached("SELECT 0,id FROM groups WHERE ?1 IS NOT NULL AND subscribed AND NOT archived AND NOT skip_auto
            AND (last_update<=?1 OR last_update>?3)
            UNION ALL SELECT 1,id FROM routes WHERE ?2 IS NOT NULL AND remote AND auto_update AND (last_update<=?2 OR last_update>?3)").db()?;
        q.query_map(params![cutoff(groups), cutoff(routes), at], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .db()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .db()
    }
}

fn require_created(n: usize) -> Result<()> {
    if n == 1 {
        Ok(())
    } else {
        Err(Error::LimitExceeded)
    }
}
fn identity(p: &Profile) -> Result<[u8; 32]> {
    let bytes = Zeroizing::new(
        serde_json::to_vec(&(p.kind, &p.settings)).map_err(|_| Error::InvalidProfile)?,
    );
    Ok(Sha256::digest(&*bytes).into())
}
fn name_key(p: &Profile) -> (String, String, Option<(String, u16)>) {
    (
        p.kind.as_str().into(),
        p.name.clone(),
        endpoint(p).map(|(s, port)| (s.into(), port)),
    )
}
