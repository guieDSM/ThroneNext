//! Import the legacy repositories into a new, empty store. All reads use
//! fixed statements in read transactions, all writes share one transaction.
use crate::{DbResultExt, Store, harden, traffic};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params, types::ValueRef};
use serde_json::{Map, Value, json};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    time::{Duration, Instant},
};
use throne_model::*;
use throne_routing as routing;

mod convert;
const BAD: Error = Error::InvalidInput;
const MAX_ROWS: usize = 100_000;

struct Source {
    db: Connection,
    tables: HashSet<String>,
}

impl Source {
    fn open(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err(BAD);
        }
        let meta = path.symlink_metadata().map_err(|_| Error::Io)?;
        if !meta.is_file() || meta.len() > 4 * 1024 * 1024 * 1024 {
            return Err(Error::LimitExceeded);
        }
        let mut db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .db()?;
        harden(&db)?;
        let start = Instant::now();
        let mut calls = 0;
        db.progress_handler(
            10_000,
            Some(move || {
                calls += 1;
                calls > 100_000 || start.elapsed() > Duration::from_secs(300)
            }),
        )
        .db()?;
        db.execute_batch("PRAGMA query_only=ON; BEGIN;").db()?;
        let mut tables = HashSet::new();
        {
            let mut q = db
                .prepare("SELECT name,type,sql FROM sqlite_schema LIMIT 256")
                .db()?;
            let mut rows = q.query([]).db()?;
            let mut count = 0;
            while let Some(row) = rows.next().db()? {
                count += 1;
                if count >= 256 {
                    return Err(Error::LimitExceeded);
                }
                let kind: String = row.get(1).db()?;
                match kind.as_str() {
                    "index" => (),
                    "table" => {
                        let sql: String = row.get(2).db()?;
                        if !sql.to_ascii_uppercase().starts_with("CREATE TABLE ") {
                            return Err(BAD);
                        }
                        tables.insert(row.get(0).db()?);
                    }
                    _ => return Err(BAD),
                }
            }
        }
        Ok(Self { db, tables })
    }
    fn has(&self, t: &str) -> bool {
        self.tables.contains(t)
    }

    fn rows(
        &self,
        sql: &'static str,
        param: Option<i64>,
        limit: usize,
        mut f: impl FnMut(Value) -> Result<()>,
    ) -> Result<()> {
        let mut q = self.db.prepare_cached(sql).db()?;
        let columns = q.column_names().map(|x| x.to_string()).collect::<Vec<_>>();
        let mut rows = q.query(rusqlite::params_from_iter(param)).db()?;
        let mut remaining = limit;
        let mut budget = 256 * 1024 * 1024usize;
        while let Some(row) = rows.next().db()? {
            remaining = remaining.checked_sub(1).ok_or(Error::LimitExceeded)?;
            let mut map = Map::new();
            for (i, name) in columns.iter().enumerate() {
                let val = match row.get_ref(i).db()? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(n) => json!(n),
                    ValueRef::Text(t) => {
                        budget = budget.checked_sub(t.len()).ok_or(Error::LimitExceeded)?;
                        if t.len() > MAX_DOCUMENT {
                            return Err(Error::LimitExceeded);
                        }
                        json!(std::str::from_utf8(t).map_err(|_| BAD)?)
                    }
                    _ => return Err(BAD),
                };
                map.insert(name.clone(), val);
            }
            f(Value::Object(map))?;
        }
        Ok(())
    }
}
fn number(row: &Value, key: &str) -> Result<i64> {
    row[key].as_i64().ok_or(BAD)
}
fn id(row: &Value, key: &str) -> Result<Id> {
    let n = number(row, key)?;
    if (0..=i32::MAX as i64).contains(&n) {
        Ok(n)
    } else {
        Err(BAD)
    }
}
fn string<'a>(row: &'a Value, key: &str) -> &'a str {
    row[key].as_str().unwrap_or_default()
}
fn yes(row: &Value, key: &str) -> bool {
    row[key] == 1
}
fn positive(row: &Value, key: &str) -> i64 {
    row[key].as_i64().unwrap_or_default().max(0)
}

impl Store {
    /// Paths must be checked by the application. The source must be a closed
    /// database or a consistent copy of the original SQLite file set.
    pub fn migrate(&self, main: &Path, stats: Option<&Path>) -> Result<Migration> {
        let input = Source::open(main)?;
        if !input.has("groups") || !input.has("profiles") {
            return Err(BAD);
        }
        let stats = stats.map(Source::open).transpose()?;
        self.atomic(|| {
            let populated: bool = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM groups UNION ALL SELECT 1 FROM profiles
                    UNION ALL SELECT 1 FROM routes UNION ALL SELECT 1 FROM otp UNION ALL SELECT 1 FROM traffic
                    UNION ALL SELECT 1 FROM meta WHERE name<>'key_check' UNION ALL SELECT 1 FROM sqlite_sequence)",
                [], |r| r.get(0),
            ).db()?;
            if populated {
                return Err(Error::Conflict);
            }
            let mut report = Migration::default();
            self.migrate_catalogue(&input, &mut report)?;
            self.migrate_routes(&input, &mut report)?;
            if input.has("otp_profiles") {
                input.rows("SELECT * FROM otp_profiles ORDER BY sort_order,id", None, 4096, |row| {
                    let oid = id(&row, "id")?;
                    match convert::otp(&row).and_then(|e| self.put_otp(Some(oid), &e, true)) {
                        Ok(_) => report.otp += 1,
                        Err(Error::InvalidInput | Error::Unsupported) => self.quarantine("otp", oid, &row, &mut report)?,
                        Err(e) => return Err(e),
                    }
                    Ok(())
                })?;
            }
            self.reserve_legacy_ids(&input)?;
            self.migrate_settings(&input, &mut report)?;
            if let Some(stats) = stats {
                self.migrate_stats(&stats, &mut report)?;
            }
            self.db.execute(
                "INSERT INTO meta VALUES('migration',?)",
                [self.vault.seal("migration", 0, &report)?],
            ).db()?;
            Ok(report)
        })
    }

    // Reserve IDs even for quarantined records. entity_ids may be missing
    // or out of date. New WARP entries must never reuse these IDs.
    fn reserve_legacy_ids(&self, input: &Source) -> Result<()> {
        let mut counters = Value::Null;
        if input.has("entity_ids") {
            input.rows("SELECT * FROM entity_ids", None, 1, |row| {
                counters = row;
                Ok(())
            })?;
        }
        for (src, dest, column, sql) in [
            (
                "groups",
                "groups",
                "group_last_id",
                "SELECT max(id) FROM groups",
            ),
            (
                "profiles",
                "profiles",
                "profile_last_id",
                "SELECT max(id) FROM profiles",
            ),
            (
                "route_profiles",
                "routes",
                "route_profile_last_id",
                "SELECT max(id) FROM route_profiles",
            ),
            (
                "otp_profiles",
                "otp",
                "otp_profile_last_id",
                "SELECT max(id) FROM otp_profiles",
            ),
        ] {
            let mut high = positive(&counters, column);
            if input.has(src) {
                let last: Option<i64> = input.db.query_row(sql, [], |r| r.get(0)).db()?;
                high = high.max(last.unwrap_or_default());
            }
            self.reserve_ids(dest, high)?;
        }
        Ok(())
    }

    fn reserve_ids(&self, table: &str, high: i64) -> Result<()> {
        if !(0..=i64::from(i32::MAX)).contains(&high) {
            return Err(BAD);
        }
        if self
            .db
            .execute(
                "UPDATE sqlite_sequence SET seq=max(seq,?) WHERE name=?",
                params![high, table],
            )
            .db()?
            == 0
        {
            self.db
                .execute(
                    "INSERT INTO sqlite_sequence(name,seq) VALUES(?,?)",
                    params![table, high],
                )
                .db()?;
        }
        Ok(())
    }

    fn migrate_settings(&self, input: &Source, report: &mut Migration) -> Result<()> {
        let mut values = Map::new();
        if input.has("settings") {
            let mut size = 0;
            input.rows(
                "SELECT key,value FROM settings ORDER BY key",
                None,
                4096,
                |mut row| {
                    let value = row["value"].take();
                    let key = row["key"].as_str().ok_or(BAD)?;
                    size += key.len() + value.as_str().ok_or(BAD)?.len();
                    if size > MAX_DOCUMENT {
                        return Err(Error::LimitExceeded);
                    }
                    if values.insert(key.into(), value).is_some() {
                        return Err(BAD);
                    }
                    Ok(())
                },
            )?;
        }
        let count = values.len();
        let mut settings = convert::settings(&mut values)?;
        if let Some((mut profile, enabled)) = convert::warp(&mut values)? {
            let group = Group {
                name: "WARP".into(),
                archived: !enabled,
                ..Group::default()
            };
            let gid = self.put_group(None, &group, true)?;
            let pid = self.put_profile(None, gid, &mut profile, true)?;
            settings.warp = enabled.then_some(pid);
            report.groups += 1;
            report.profiles += 1;
        }
        self.put_settings(&settings)?;
        report.settings = (count - values.len()) as u32;
        if !values.is_empty() {
            self.archive("settings", 0, &Value::Object(values))?;
        }
        Ok(())
    }

    pub fn migration(&self) -> Result<Option<Migration>> {
        let b: Option<Vec<u8>> = self
            .db
            .query_row("SELECT payload FROM meta WHERE name='migration'", [], |r| {
                r.get(0)
            })
            .optional()
            .db()?;
        b.map(|bytes| self.vault.open("migration", 0, &bytes))
            .transpose()
    }

    /// Browsing the archive never reads its encrypted payloads.
    pub fn legacy_items(&self, offset: u32, limit: u16) -> Result<Vec<LegacyItem>> {
        if !(1..=500).contains(&limit) {
            return Err(Error::LimitExceeded);
        }
        let mut query = self.db.prepare_cached(
            "SELECT category,source_id FROM legacy ORDER BY category,source_id LIMIT ? OFFSET ?"
        ).db()?;
        let mut rows = query.query(params![limit, offset]).db()?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next().db()? {
            let key: String = row.get(0).db()?;
            entries.push(LegacyItem {
                category: serde_json::from_value(Value::String(key)).map_err(|_| Error::Storage)?,
                source_id: row.get(1).db()?,
            });
        }
        Ok(entries)
    }

    pub fn read_legacy(&self, item: LegacyItem, offset: u32) -> Result<LegacyChunk> {
        const CHUNK: usize = 1024 * 1024;
        let key = serde_json::to_value(item.category).map_err(|_| Error::Internal)?;
        let key = key.as_str().ok_or(Error::Internal)?;
        let body: Vec<u8> = self
            .db
            .query_row(
                "SELECT body FROM legacy WHERE category=? AND source_id=?",
                params![key, item.source_id],
                |row| row.get(0),
            )
            .db()?;
        let bytes = self
            .vault
            .open_json(&format!("legacy/{key}"), item.source_id, &body)?;
        let json = std::str::from_utf8(&bytes).map_err(|_| Error::Storage)?;
        let start = offset as usize;
        if start >= json.len() || !json.is_char_boundary(start) {
            return Err(BAD);
        }
        let mut end = (start + CHUNK).min(json.len());
        while !json.is_char_boundary(end) {
            end -= 1;
        }
        Ok(LegacyChunk {
            data: Secret(json[start..end].to_owned()),
            next: (end < json.len()).then_some(end as u32),
        })
    }

    fn archive(&self, category: &str, id: Id, row: &Value) -> Result<()> {
        let bytes = self.vault.seal(&format!("legacy/{category}"), id, row)?;
        self.db
            .execute(
                "INSERT INTO legacy VALUES(?,?,?)",
                params![category, id, bytes],
            )
            .db()?;
        Ok(())
    }
    fn quarantine(
        &self,
        category: &str,
        id: Id,
        row: &Value,
        report: &mut Migration,
    ) -> Result<()> {
        self.archive(category, id, row)?;
        report.quarantined += 1;
        Ok(())
    }

    fn migrate_catalogue(&self, input: &Source, r: &mut Migration) -> Result<()> {
        let mut groups = HashSet::new();
        let mut counts = HashMap::new();
        let mut indexes = HashMap::new();
        let mut positions = HashMap::new();
        if input.has("groups_order") {
            input.rows(
                "SELECT group_id,display_order FROM groups_order ORDER BY display_order",
                None,
                2048,
                |row| {
                    positions.insert(id(&row, "group_id")?, positions.len());
                    Ok(())
                },
            )?;
        }
        input.rows("SELECT * FROM groups ORDER BY id", None, 2048, |row| {
            let gid = id(&row, "id")?;
            let mut group = convert::group(&row, gid);
            if throne_config::validate_group(&group).is_err() {
                group.subscription = None;
                if text(&group.name, 256).is_err() {
                    group.name = format!("Group {gid}");
                }
                self.quarantine("group", gid, &row, r)?;
            }
            self.put_group(Some(gid), &group, true)?;
            groups.insert(gid);
            let pos = positions.get(&gid).copied().unwrap_or(2048 + groups.len());
            let usage = subscription_quota(string(&row, "info")).unwrap_or_default();
            self.db
                .execute(
                    "UPDATE groups SET position=?,last_update=?,quota=? WHERE id=?",
                    params![
                        pos,
                        positive(&row, "sub_last_update"),
                        serde_json::to_string(&usage).map_err(|_| BAD)?,
                        gid
                    ],
                )
                .db()?;
            let order = string(&row, "profiles_json");
            if !order.is_empty() {
                let ids = strict_json(order.as_bytes(), MAX_DOCUMENT)?;
                for (i, n) in ids.as_array().ok_or(BAD)?.iter().enumerate() {
                    if i >= MAX_PROFILES || indexes.len() >= MAX_ROWS {
                        return Err(Error::LimitExceeded);
                    }
                    indexes.insert((gid, n.as_i64().ok_or(BAD)?), i);
                }
            }
            r.groups += 1;
            Ok(())
        })?;

        // Insert simple profiles first. Chains may reference a higher ID.
        let mut simple = HashSet::new();
        let mut valid = HashSet::new();
        for chains in [false, true] {
            let sql = if chains {
                "SELECT * FROM profiles WHERE type='chain' ORDER BY id"
            } else {
                "SELECT * FROM profiles WHERE type<>'chain' ORDER BY id"
            };
            input.rows(sql,None,MAX_ROWS,|row|{
                let pid=id(&row,"id")?;
                let gid=id(&row,"gid")?;
                let Ok(mut p)=convert::profile(&row,&simple,&groups,chains) else{
                    return self.quarantine("profile",pid,&row,r);
                };
                if !groups.contains(&gid){return self.quarantine("profile",pid,&row,r);}
                let count=counts.entry(gid).or_insert(0usize);
                *count+=1;
                if *count>MAX_PROFILES || valid.len()>=MAX_ROWS{return Err(Error::LimitExceeded);}
                self.put_profile(Some(pid),gid,&mut p,true)?;
                valid.insert(pid);
                if !matches!(p.kind,Protocol::Chain | Protocol::Autoselector){simple.insert(pid);}
                if p.kind==Protocol::Autoselector{
                    self.archive("selector",pid,&row)?;
                    let mut raw=strict_json(string(&row,"outbound_json").as_bytes(),MAX_PROFILE)?;
                    if let Ok(entries)=serde_json::from_value::<Vec<SelectorUsage>>(raw["history"].take())
                        && let Err(e)=self.put_history(pid,&entries)
                        && e!=Error::InvalidInput {return Err(e);}
                }
                let pos=indexes.get(&(gid,pid)).copied().unwrap_or(MAX_PROFILES+*count);
                let latency=row["latency"].as_i64().filter(|x|(-1..=i64::from(i32::MAX)).contains(x)&& *x!=0);
                let country=string(&row,"test_country");
                let country=(!country.is_empty() && text(country,64).is_ok()).then_some(country);
                let ip=string(&row,"ip_out").parse::<std::net::IpAddr>().ok().map(|a|a.to_string());
                self.db.prepare_cached("UPDATE profiles SET position=?,latency_ms=?,latency_at=?,upload=?,download=?,country=?,exit_ip=?,download_bps=?,upload_bps=? WHERE id=?").db()?
                    .execute(params![pos,latency,positive(&row,"latency_at"),positive(&row,"traffic_up"),positive(&row,"traffic_dl"),country,ip,
                        convert::speed(string(&row,"dl_speed")),convert::speed(string(&row,"ul_speed")),pid]).db()?;
                r.profiles+=1;
                Ok(())
            })?;
        }
        input.rows("SELECT * FROM groups ORDER BY id", None, 2048, |row| {
            let gid = id(&row, "id")?;
            let mut group = self.get_group(gid)?;
            let target = |key: &str| row[key].as_i64().filter(|n| *n >= 0);
            group.front = target("front_proxy_id");
            group.landing = target("landing_proxy_id");
            if group
                .front
                .iter()
                .chain(&group.landing)
                .any(|n| !simple.contains(n))
                || throne_config::validate_group(&group).is_err()
            {
                self.quarantine("group_links", gid, &row, r)?;
            } else if group.front.is_some() || group.landing.is_some() {
                self.put_group(Some(gid), &group, false)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    fn migrate_routes(&self, input: &Source, r: &mut Migration) -> Result<()> {
        if !input.has("route_profiles") {
            return Ok(());
        }
        let mut total = 0;
        input.rows(
            "SELECT * FROM route_profiles ORDER BY id",
            None,
            1024,
            |row| {
                let rid = id(&row, "id")?;
                let mut rules = Vec::new();
                let mut size = 0;
                if !yes(&row, "is_raw") && input.has("route_rules") {
                    input.rows(
                        "SELECT * FROM route_rules WHERE route_profile_id=? ORDER BY rule_order",
                        Some(rid),
                        MAX_RULES,
                        |rule| {
                            total += 1;
                            size += serde_json::to_vec(&rule).map_err(|_| BAD)?.len();
                            if total > MAX_ROWS || size > MAX_DOCUMENT {
                                return Err(Error::LimitExceeded);
                            }
                            rules.push(rule);
                            Ok(())
                        },
                    )?;
                }
                let record = convert::route(&row, &rules).and_then(|route| {
                    for target in routing::references(&route) {
                        self.db
                            .query_row("SELECT 1 FROM profiles WHERE id=?", [target], |_| Ok(()))
                            .db()?;
                    }
                    Ok(route)
                });
                match record {
                    Ok(route) => {
                        self.put_route(Some(rid), &route, true)?;
                        self.db
                            .execute(
                                "UPDATE routes SET last_update=? WHERE id=?",
                                params![positive(&row, "remote_last_update"), rid],
                            )
                            .db()?;
                        r.routes += 1;
                    }
                    Err(
                        e
                        @ (Error::Storage | Error::Io | Error::Conflict | Error::SecretProtection),
                    ) => {
                        return Err(e);
                    }
                    Err(_) => {
                        self.quarantine("route", rid, &json!({"profile":row,"rules":rules}), r)?
                    }
                }
                Ok(())
            },
        )
    }

    fn migrate_stats(&self, src: &Source, r: &mut Migration) -> Result<()> {
        let mut add=self.db.prepare_cached("INSERT INTO traffic VALUES(?,?,?,?,?)
            ON CONFLICT(subject,seconds,bucket) DO UPDATE SET up=up+excluded.up,down=down+excluded.down").db()?;
        if !src.has("config_traffic_minute") && !src.has("app_traffic_minute") {
            return Err(BAD);
        }
        for (t, sql, step, app) in [
            (
                "config_traffic_minute",
                "SELECT profile_id,bucket_start,up,down FROM config_traffic_minute",
                60,
                false,
            ),
            (
                "config_traffic_hour",
                "SELECT profile_id,bucket_start,up,down FROM config_traffic_hour",
                3600,
                false,
            ),
            (
                "app_traffic_minute",
                "SELECT process_name,bucket_start,up,down FROM app_traffic_minute",
                60,
                true,
            ),
            (
                "app_traffic_hour",
                "SELECT process_name,bucket_start,up,down FROM app_traffic_hour",
                3600,
                true,
            ),
        ] {
            if !src.has(t) {
                continue;
            }
            let mut q = src.db.prepare(sql).db()?;
            let mut rows = q.query([]).db()?;
            while let Some(row) = rows.next().db()? {
                if r.traffic_rows >= 5_000_000 {
                    return Err(Error::LimitExceeded);
                }
                let key = if app {
                    Subject::App(row.get(0).db()?)
                } else {
                    Subject::Profile(row.get(0).db()?)
                };
                let b: i64 = row.get(1).db()?;
                let up: i64 = row.get(2).db()?;
                let down: i64 = row.get(3).db()?;
                if b < 0 || b % step != 0 || up < 0 || down < 0 {
                    return Err(BAD);
                }
                add.execute(params![traffic::key(&key)?, step, b, up, down])
                    .db()?;
                r.traffic_rows += 1;
            }
        }
        for (name, sql) in [
            ("config_meta", "SELECT * FROM config_meta"),
            ("app_meta", "SELECT * FROM app_meta"),
        ] {
            if src.has(name) {
                let mut n = 0;
                src.rows(sql, None, MAX_ROWS, |row| {
                    n += 1;
                    self.archive(name, n, &row)
                })?;
            }
        }
        Ok(())
    }
}
