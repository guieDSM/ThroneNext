use crate::{DbResultExt, Store};
use rusqlite::{OptionalExtension, params};
use std::collections::{HashMap, HashSet};
use throne_model::*;

const MAX_HISTORY: usize = 2000;

impl Store {
    pub fn selector_history(&self, id: Id) -> Result<Vec<SelectorUsage>> {
        if self.get_profile(id)?.1.kind != Protocol::Autoselector {
            return Err(Error::InvalidProfile);
        }
        let body: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT payload FROM meta WHERE name=?",
                [format!("selector/{id}")],
                |r| r.get(0),
            )
            .optional()
            .db()?;
        match body {
            Some(buf) => self.vault.open("selector", id, &buf),
            None => Ok(Vec::new()),
        }
    }

    pub(super) fn put_history(&self, id: Id, entries: &[SelectorUsage]) -> Result<()> {
        let mut seen = HashSet::new();
        if entries.len() > MAX_HISTORY
            || entries.iter().any(|e| {
                e.id < 0
                    || !seen.insert(e.id)
                    || e.first < 0
                    || e.last < e.first
                    || !e.name.is_empty() && text(&e.name, 256).is_err()
            })
        {
            return Err(Error::InvalidInput);
        }
        let encrypted = self.vault.seal("selector", id, entries)?;
        self.db
            .execute(
                "INSERT OR REPLACE INTO meta VALUES(?,?)",
                params![format!("selector/{id}"), encrypted],
            )
            .db()?;
        Ok(())
    }

    pub fn selector_built(&self, id: Id, ids: &[Id]) -> Result<()> {
        crate::batch(ids)?;
        let old = self.selector_history(id)?;
        let mut entries: HashMap<Id, SelectorUsage> =
            old.iter().map(|item| (item.id, item.clone())).collect();
        let mut ranked = Vec::with_capacity((old.len() + ids.len()).min(MAX_HISTORY));
        let mut st = self
            .db
            .prepare_cached("SELECT name FROM profiles WHERE id=?")
            .db()?;
        let at = now();
        for &key in ids {
            let mut item = entries.remove(&key).unwrap_or(SelectorUsage {
                id: key,
                first: at,
                ..Default::default()
            });
            item.name = st.query_row([key], |r| r.get(0)).db()?;
            item.last = at.max(item.first);
            item.builds = item.builds.saturating_add(1);
            ranked.push(item);
        }
        ranked.extend(
            old.into_iter()
                .filter(|item| entries.contains_key(&item.id))
                .take(MAX_HISTORY.saturating_sub(ids.len())),
        );
        self.put_history(id, &ranked)
    }

    pub fn record_recheck(
        &self,
        selector: Id,
        members: &[Id],
        delays: &[(Id, u32)],
        all_tested: bool,
    ) -> Result<Vec<TestResult>> {
        let mut current = self.selector_history(selector)?;
        let delays: HashMap<_, _> = delays.iter().copied().collect();
        // URLTest on upstream sing-box can omit cached members. The Throne
        // selector runs a complete sweep. A wholly failed round may also mean
        // a local outage, so never mark a whole group unavailable from it.
        let complete = all_tested && !delays.is_empty();
        self.atomic(|| {
            let mut results = Vec::new();
            for &id in members {
                let latency = delays.get(&id).copied();
                if latency.is_none() && !complete {
                    continue;
                }
                let result = TestResult {
                    profile_id: id,
                    latency_ms: latency.map(|n| n.max(1)),
                    error: latency.is_none().then_some(Error::Network),
                    ..Default::default()
                };
                if result.error.is_some()
                    && let Some(item) = current.iter_mut().find(|m| m.id == id)
                {
                    item.fails = item.fails.saturating_add(1);
                }
                self.save_test(TestKind::Url, &result)?;
                results.push(result);
            }
            if complete {
                self.put_history(selector, &current)?;
            }
            Ok(results)
        })
    }
}
