use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ipc::{Command, ExportFormat, Preview, Source};
use throne_config::Catalog;
use throne_subscription as sub;
use zeroize::Zeroizing;

fn batch(ids: &[Id]) -> Result<()> {
    if ids.is_empty() || ids.len() > MAX_PROFILES {
        return Err(Error::LimitExceeded);
    }
    let mut seen = HashSet::with_capacity(ids.len());
    if ids.iter().any(|id| *id < 0 || !seen.insert(*id)) {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

fn wireguard() -> Result<KeyPair> {
    let mut key = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *key).map_err(|_| Error::SecretProtection)?;
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
    let public = x25519_dalek::x25519(*key, x25519_dalek::X25519_BASEPOINT_BYTES);
    Ok(KeyPair {
        private: Secret(STANDARD.encode(key.as_slice())),
        public: STANDARD.encode(public),
    })
}
impl Service {
    fn changed(&mut self, reply: Reply) -> Result<Reply> {
        self.emit(Event::Catalog);
        Ok(reply)
    }
    fn editable_profiles(&self, ids: &[Id]) -> Result<()> {
        batch(ids)?;
        let protected = self.protected();
        if ids.iter().any(|id| protected.contains(id)) {
            return Err(Error::Busy);
        }
        self.jobs.allow_profiles(&self.db, ids)
    }
    fn editable_group(&self, id: Id) -> Result<()> {
        self.jobs.available(false, id)?;
        let protected = self.protected();
        if !protected.is_empty()
            && self
                .db
                .members(id)?
                .iter()
                .any(|p| protected.contains(&p.id))
        {
            return Err(Error::Busy);
        }
        Ok(())
    }
    fn editable_route(&self, id: Id) -> Result<()> {
        if self.active_route() == Some(id) {
            return Err(Error::Busy);
        }
        self.jobs.available(true, id)
    }
    fn export_profiles(&self, ids: &[Id], format: ExportFormat) -> Result<Reply> {
        batch(ids)?;
        let mut profiles = Vec::with_capacity(ids.len());
        let mut remaining = MAX_DOCUMENT;
        for id in ids {
            let (_, profile) = self.db.get_profile(*id)?;
            let size = json_size(&profile).map_err(|_| Error::InvalidProfile)?;
            remaining = remaining.checked_sub(size).ok_or(Error::LimitExceeded)?;
            profiles.push(profile);
        }
        Ok(Reply::Export(sub::export(
            &profiles,
            format != ExportFormat::Json,
            format == ExportFormat::Base64,
        )?))
    }
    fn select(&mut self, member: Id) -> Result<Reply> {
        if member < -1 {
            return Err(Error::InvalidInput);
        }
        let active = self.active.as_mut().ok_or(Error::Unavailable)?;
        let id = active.start.profile_id;
        let (group, mut profile) = self.db.get_profile(id)?;
        if profile.kind != Protocol::Autoselector {
            return Err(Error::Unsupported);
        }
        self.jobs.available(false, group)?;
        let values = profile
            .settings
            .as_object_mut()
            .ok_or(Error::InvalidProfile)?;
        let previous = values
            .remove("pinned_id")
            .and_then(|v| v.as_i64())
            .unwrap_or(-1);
        if member >= 0 {
            values.insert("pinned_id".into(), member.into());
        }
        active.engine.select(member)?;
        if let Err(e) = self.db.save_profile(Some(id), group, profile) {
            let _ = active
                .engine
                .select(previous)
                .or_else(|_| active.engine.select(-1));
            return Err(e);
        }
        self.changed(Reply::Ok)
    }
    pub(super) fn dispatch(&mut self, cmd: Command) -> Result<Reply> {
        use Command as C;
        if self.closing {
            return Err(Error::Unavailable);
        }
        match cmd {
            C::Hello {} => {
                self.hello = true;
                Ok(Reply::Hello {
                    version: ipc::VERSION,
                    max_frame: MAX_FRAME,
                    capabilities: self.engines.capabilities(),
                })
            }
            C::Subscribe { topics } => {
                if topics.len() > 6
                    || topics
                        .iter()
                        .enumerate()
                        .any(|(i, t)| topics[..i].contains(t))
                {
                    return Err(Error::InvalidInput);
                }
                self.topics = topics;
                Ok(Reply::Ok)
            }
            C::Status {} => Ok(Reply::Status(self.status())),
            C::Migration {} => Ok(Reply::Migration(self.db.migration()?)),
            C::LegacyItems { offset, limit } => {
                Ok(Reply::LegacyItems(self.db.legacy_items(offset, limit)?))
            }
            C::ReadLegacy { item, offset } => {
                Ok(Reply::LegacyChunk(self.db.read_legacy(item, offset)?))
            }
            C::Backups {} => Ok(Reply::Backups(self.dir.backups()?)),
            C::Backup {} => {
                if self.active.is_some() || self.jobs.busy() {
                    return Err(Error::Busy);
                }
                self.flush()?;
                Ok(Reply::Backup(backup(&self.dir, &self.db)?))
            }
            C::Restore { at, parts } => {
                if self.active.is_some() || self.jobs.busy() {
                    return Err(Error::Busy);
                }
                self.flush()?;
                let undo = restore(&self.dir, &self.db, at, &parts)?;
                self.settings = self.db.settings()?;
                self.refresh_at = Instant::now() + Duration::from_secs(30);
                self.changed(Reply::Backup(undo))
            }
            C::Settings {} => Ok(Reply::Settings(Box::new(self.settings.clone()))),
            C::SetSettings { settings } => {
                if self.active.is_some() {
                    return Err(Error::Busy);
                }
                self.db.save_settings(&settings)?;
                self.settings = *settings;
                self.changed(Reply::Ok)
            }
            C::Groups {} => Ok(Reply::Groups(self.db.groups()?)),
            C::GetGroup { id } => Ok(Reply::Group(self.db.get_group(id)?)),
            C::SaveGroup { id, group } => {
                if let Some(id) = id {
                    self.editable_group(id)?;
                }
                let id = self.db.save_group(id, &group)?;
                self.changed(Reply::Id(id))
            }
            C::DeleteGroup { id } => {
                self.editable_group(id)?;
                self.db.delete_group(id)?;
                self.changed(Reply::Ok)
            }
            C::OrderGroups { ids } => {
                self.db.order_groups(&ids)?;
                self.changed(Reply::Ok)
            }
            C::Profiles {
                group_id,
                offset,
                limit,
            } => Ok(Reply::Profiles(self.db.profiles(group_id, offset, limit)?)),
            C::GetProfile { id } => Ok(Reply::Profile(self.db.get_profile(id)?.1)),
            C::SaveProfile {
                id,
                group_id,
                profile,
            } => {
                self.jobs.available(false, group_id)?;
                if let Some(id) = id {
                    self.editable_profiles(&[id])?;
                }
                let id = self.db.save_profile(id, group_id, profile)?;
                self.changed(Reply::Id(id))
            }
            C::DeleteProfiles { ids } => {
                self.editable_profiles(&ids)?;
                self.db.delete_profiles(&ids)?;
                self.changed(Reply::Ok)
            }
            C::MoveProfiles { ids, group_id } => {
                self.editable_profiles(&ids)?;
                self.jobs.available(false, group_id)?;
                self.db.move_profiles(&ids, group_id)?;
                self.changed(Reply::Ok)
            }
            C::CopyProfiles { ids, group_id } => {
                self.jobs.available(false, group_id)?;
                let changes = self.db.copy_profiles(&ids, group_id)?;
                self.changed(Reply::Changes(changes))
            }
            C::OrderProfiles { ids, group_id } => {
                self.jobs.available(false, group_id)?;
                self.db.order_profiles(&ids, group_id)?;
                self.changed(Reply::Ok)
            }
            C::Deduplicate { group_id } | C::RemoveUnavailable { group_id } => {
                self.jobs.available(false, group_id)?;
                let diff = self.db.prune(
                    group_id,
                    matches!(cmd, C::RemoveUnavailable { .. }),
                    &self.protected(),
                )?;
                self.changed(Reply::Changes(diff))
            }
            C::Import {
                group_id,
                data,
                replace,
            } => {
                self.jobs.available(false, group_id)?;
                let profiles = sub::parse(&data.0)?;
                let changes =
                    self.db
                        .import(group_id, profiles, replace, &self.protected(), None)?;
                self.changed(Reply::Changes(changes))
            }
            C::PreviewImport { data } => {
                let items = sub::parse(&data.0)?
                    .into_iter()
                    .map(|p| Preview {
                        name: p.name,
                        kind: p.kind,
                    })
                    .collect();
                Ok(Reply::Preview(items))
            }
            C::PreviewSource { data } => {
                let route = data
                    .0
                    .split('/')
                    .nth(2)
                    .is_some_and(|op| op.eq_ignore_ascii_case("remoteroute"));
                let items = sub::sources(&data.0)?
                    .into_iter()
                    .map(|(url, name)| Source { url, name, route })
                    .collect();
                Ok(Reply::Sources(items))
            }
            C::Export { ids, format } => self.export_profiles(&ids, format),
            C::Refresh { group_id } => {
                Ok(Reply::Job(self.jobs.refresh(&self.db, false, group_id)?))
            }

            C::Routes {} => Ok(Reply::Routes(self.db.routes()?)),
            C::RuleSets {} => Ok(Reply::RuleSets(self.engines.rule_sets()?)),
            C::InstallRuleSet { source, sha256 } => Ok(Reply::Job(self.jobs.install(
                &self.engines,
                source,
                sha256,
            )?)),
            C::RemoveRuleSet { sha256 } => {
                if self.active.is_some() || self.jobs.busy() {
                    return Err(Error::Busy);
                }
                let file = RuleSet::managed_file(&sha256)?;
                if self.settings.adblock.as_ref() == Some(&file) {
                    return Err(Error::Conflict);
                }
                for route in self.db.routes()? {
                    if self
                        .db
                        .get_route(route.id)?
                        .rule_set
                        .iter()
                        .any(|a| a.file == file)
                    {
                        return Err(Error::Conflict);
                    }
                }
                self.engines.remove_rule_set(&sha256)?;
                self.changed(Reply::Ok)
            }
            C::GetRoute { id } => Ok(Reply::Route(Box::new(self.db.get_route(id)?))),
            C::SaveRoute { id, route } => {
                if let Some(id) = id {
                    self.editable_route(id)?;
                }
                let id = self.db.save_route(id, &route)?;
                self.changed(Reply::Id(id))
            }
            C::DeleteRoute { id } => {
                self.editable_route(id)?;
                self.db.delete_route(id)?;
                self.changed(Reply::Ok)
            }
            C::ImportRoute { data } => {
                let route = self.db.importable_route(&data.0)?;
                let id = self.db.save_route(None, &route)?;
                self.changed(Reply::Id(id))
            }
            C::PreviewRoute { data } => {
                Ok(Reply::Route(Box::new(self.db.importable_route(&data.0)?)))
            }
            C::ExportRoute { id, link } => Ok(Reply::Export(self.db.export_route(id, link)?)),
            C::RefreshRoute { id } => {
                self.editable_route(id)?;
                Ok(Reply::Job(self.jobs.refresh(&self.db, true, id)?))
            }
            C::Explain { route_id, probe } => Ok(Reply::Decision(throne_routing::explain(
                &self.db.get_route(route_id)?,
                &probe,
            )?)),
            C::Exceptions {
                route_ids,
                entries,
                remove,
            } => {
                if route_ids.len() > 64 {
                    return Err(Error::LimitExceeded);
                }
                for id in &route_ids {
                    self.editable_route(*id)?;
                }
                self.db.exceptions(&route_ids, &entries, remove)?;
                self.changed(Reply::Ok)
            }
            C::Capture { enabled, site } => {
                if enabled {
                    if self.capture.is_some() {
                        return Err(Error::Busy);
                    }
                    self.capture = Some(Bridge::listen(&site.ok_or(Error::InvalidInput)?)?);
                } else {
                    self.capture = None;
                }
                Ok(Reply::Ok)
            }
            C::Validate { start } => {
                self.engines
                    .check(&self.prepare(&start)?, &self.disconnected)?;
                Ok(Reply::Ok)
            }
            C::Start { start } => self.start(start),
            C::Stop {} => {
                self.stop()?;
                Ok(Reply::Status(self.status()))
            }
            C::Recover {} => {
                if self.active.is_some() {
                    return Err(Error::Busy);
                }
                self.recover()?;
                let status = self.status();
                self.emit(Event::State(status.clone()));
                Ok(Reply::Status(status))
            }
            C::Stats {} => {
                let mut stats = self
                    .active
                    .as_ref()
                    .map(|a| a.engine.stats())
                    .unwrap_or_default();
                if let Some(usage) = throne_sys::usage() {
                    stats.core_memory_bytes = Some(usage.rss);
                    stats.core_cpu_micros = Some(usage.cpu_micros);
                }
                Ok(Reply::Stats(stats))
            }
            C::Connections { offset, limit } => {
                if !(1..=500).contains(&limit) {
                    return Err(Error::LimitExceeded);
                }
                let items = if let Some(active) = &self.active {
                    active.engine.connections(offset, limit)?
                } else {
                    Vec::new()
                };
                Ok(Reply::Connections(items))
            }
            C::History {
                subject,
                from,
                until,
            } => {
                self.flush()?;
                Ok(Reply::History(self.db.history(&subject, from, until)?))
            }
            C::Traffic {
                scope,
                from,
                until,
                offset,
                limit,
            } => {
                self.flush()?;
                Ok(Reply::Traffic(
                    self.db.traffic(scope, from, until, offset, limit)?,
                ))
            }
            C::ResetTraffic { profile_id } => {
                self.flush()?;
                self.db.reset_traffic(profile_id)?;
                self.changed(Reply::Ok)
            }
            C::Test { ids, kind, url } => Ok(Reply::Job(self.jobs.test(
                ids,
                kind,
                url,
                &self.settings,
            )?)),
            C::Cancel { job_id } => {
                self.jobs.cancel(job_id)?;
                Ok(Reply::Ok)
            }
            C::Selector {} => Ok(Reply::Selection(
                self.active
                    .as_mut()
                    .ok_or(Error::Unavailable)?
                    .engine
                    .selector()?,
            )),
            C::Select { member } => self.select(member),
            C::SelectorPlan { profile_id } => Ok(Reply::SelectorPlan(
                throne_config::selector_plan(&self.db, profile_id)?,
            )),
            C::SelectorHistory { profile_id } => Ok(Reply::SelectorHistory(
                self.db.selector_history(profile_id)?,
            )),
            C::Recheck {} => {
                let active = self.active.as_mut().ok_or(Error::Unavailable)?;
                let id = active.start.profile_id;
                let (_, profile) = self.db.get_profile(id)?;
                if profile.kind != Protocol::Autoselector {
                    return Err(Error::Unsupported);
                }
                let options: Selector =
                    serde_json::from_value(profile.settings).map_err(|_| Error::InvalidProfile)?;
                let url = if options.test_url.is_empty() {
                    &self.settings.test_url
                } else {
                    &options.test_url
                };
                let task = active
                    .engine
                    .prepare_recheck(url, self.settings.test_timeout_ms)?;
                Ok(Reply::Job(self.jobs.recheck(
                    task,
                    id,
                    active.engine.selector_members(),
                    options.mode == SelectorMode::Throne,
                )?))
            }
            C::WireguardKeys {} => Ok(Reply::Keys(wireguard()?)),
            C::OtpList {} => Ok(Reply::OtpList(self.db.list_otp()?)),
            C::OrderOtp { ids } => {
                self.db.order_otp(&ids)?;
                self.changed(Reply::Ok)
            }
            C::OtpSave { id, entry } => {
                let id = self.db.save_otp(id, &entry)?;
                self.changed(Reply::Id(id))
            }
            C::OtpImport { data } => {
                let entry = throne_storage::parse_otp(&data.0)?;
                let id = self.db.save_otp(None, &entry)?;
                self.changed(Reply::Id(id))
            }
            C::OtpImportBatch { data } => {
                let ids = self.db.import_otp_batch(&data.0)?;
                self.changed(Reply::Ids(ids))
            }
            C::OtpExportBatch { ids, format } => {
                Ok(Reply::Export(self.db.export_otp_batch(&ids, format)?))
            }
            C::OtpCode { id } => Ok(Reply::Code(self.db.otp_code(id)?)),
            C::OtpExport { id } => Ok(Reply::Export(self.db.otp_export(id)?)),
            C::OtpDelete { id } => {
                self.db.delete_otp(id)?;
                self.changed(Reply::Ok)
            }
            C::Shutdown {} => {
                self.shutdown()?;
                Ok(Reply::Ok)
            }
        }
    }
}
