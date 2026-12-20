//! Simulates filter decisions and live pins using only the demo catalog.
use super::{Peer, Reply};
use crate::core_client::dto::*;

impl Peer {
    fn options(&self, id: Id) -> Result<Selector> {
        let (_, profile) = self.data.profiles.get(&id).ok_or(Error::NotFound)?;
        if profile.kind != Protocol::Autoselector {
            return Err(Error::Unsupported);
        }
        serde_json::from_value(profile.settings.clone()).map_err(|_| Error::InvalidProfile)
    }

    pub(super) fn plan(&self, id: Id) -> Result<SelectorPlan> {
        let s = self.options(id)?;
        let own = &self.data.profiles[&id];
        let group = self.data.groups.get(&own.0).ok_or(Error::NotFound)?;
        let filter =
            crate::validation::name_filter(&s.name_filter).map_err(|_| Error::InvalidProfile)?;
        let mut plan = SelectorPlan::default();
        let mut candidates = Vec::new();
        for (&member, (g, profile)) in &self.data.profiles {
            if *g != s.gid {
                continue;
            }
            let delay = self
                .data
                .latency
                .get(&member)
                .copied()
                .filter(|_| s.result_validity_mins > 0);
            let skip = if matches!(
                profile.kind,
                Protocol::Autoselector
                    | Protocol::Chain
                    | Protocol::Direct
                    | Protocol::Tailscale
                    | Protocol::SingConfig
            ) {
                Some(SkipReason::Unsupported)
            } else if [group.front, group.landing].contains(&Some(member)) {
                Some(SkipReason::ChainMember)
            } else if filter.as_ref().is_some_and(|p| !p.is_match(&profile.name)) {
                Some(SkipReason::Name)
            } else if !s.country_filter.is_empty()
                && !self
                    .data
                    .info(member, *g, profile)
                    .country
                    .is_some_and(|c| {
                        s.country_filter
                            .split(',')
                            .any(|v| v.trim().eq_ignore_ascii_case(&c))
                    })
            {
                Some(SkipReason::Country)
            } else if s.exclude_unavailable && delay.is_some_and(|v| v < 0) {
                Some(SkipReason::Unavailable)
            } else {
                None
            };
            if let Some(reason) = skip {
                plan.rejected.push(RejectedMember { id: member, reason });
                continue;
            }
            let rank = delay.map_or(i32::MAX - 1, |d| if d < 0 { i32::MAX } else { d });
            candidates.push((s.pinned_id != Some(member), rank, member, delay));
        }
        candidates.sort_unstable();
        for (_, _, id, delay) in candidates {
            if plan.pool.len() >= s.pool_cap {
                plan.rejected.push(RejectedMember {
                    id,
                    reason: SkipReason::PoolLimit,
                });
                continue;
            }
            plan.pool.push(id);
            if plan.built.len() < s.build_limit {
                plan.built.push(id)
            }
            if let Some(delay_ms) = delay {
                plan.fresh.push(MemberLatency {
                    id,
                    delay_ms,
                    age_sec: 0,
                });
            }
        }
        Ok(plan)
    }

    pub(super) fn record_build(&mut self, id: Id) -> Result<()> {
        if self.data.profiles[&id].1.kind == Protocol::Autoselector {
            for member in self.plan(id)?.built {
                let at = now();
                let item = self
                    .history
                    .entry((id, member))
                    .or_insert_with(|| SelectorUsage {
                        id: member,
                        name: self.data.profiles[&member].1.name.clone(),
                        first: at,
                        ..Default::default()
                    });
                item.last = at;
                item.builds += 1;
            }
        }
        Ok(())
    }

    pub(super) fn usage(&self, id: Id) -> Result<Vec<SelectorUsage>> {
        self.options(id)?;
        Ok(self
            .history
            .iter()
            .filter(|((k, _), _)| *k == id)
            .map(|(_, v)| v.clone())
            .collect())
    }

    pub(super) fn selection(&self) -> Result<Selection> {
        let id = self.runtime.profile_id.ok_or(Error::Unavailable)?;
        let built = self.plan(id)?.built;
        let pinned_id = self.options(id)?.pinned_id.filter(|m| built.contains(m));
        let active_id = pinned_id.or_else(|| built.first().copied());
        let mut members = vec!["automatic".into()];
        let mut measurements = vec![];
        for id in built {
            members.push(format!("member-{id}"));
            if let Some(delay_ms) = self
                .data
                .latency
                .get(&id)
                .and_then(|d| u32::try_from(*d).ok())
            {
                measurements.push(LiveLatency {
                    id,
                    delay_ms,
                    measured_at: None,
                });
            }
        }
        Ok(Selection {
            active_id,
            pinned_id,
            selected: pinned_id.map_or_else(|| "automatic".into(), |id| format!("member-{id}")),
            members,
            measurements,
            history: vec![],
        })
    }

    pub(super) fn select(&mut self, member: Id) -> Result<Reply> {
        let id = self.runtime.profile_id.ok_or(Error::Unavailable)?;
        if member != -1 && !self.plan(id)?.built.contains(&member) {
            return Err(Error::InvalidInput);
        }
        let mut options = self.options(id)?;
        options.pinned_id = (member >= 0).then_some(member);
        self.data
            .profiles
            .get_mut(&id)
            .ok_or(Error::NotFound)?
            .1
            .settings = serde_json::json!(options);
        Ok(Reply::Ok)
    }
}
