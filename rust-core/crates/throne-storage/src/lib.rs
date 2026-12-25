//! SQLite persistence and read-only legacy import.
#![forbid(unsafe_code)]

mod catalog;
mod migration;
mod otp;
mod selector;
mod snapshot;
mod traffic;

pub use otp::{export_otp, parse_otp};
use rusqlite::{
    Connection, ErrorCode, OpenFlags, OptionalExtension, config::DbConfig, limits::Limit,
};
use std::{path::Path, time::Duration};
use throne_model::*;
pub use throne_vault::Vault;

const APP_ID: i64 = 1414024782;
const SCHEMA: i64 = 1;

pub struct Store {
    db: Connection,
    vault: Vault,
}

trait DbResultExt<T> {
    fn db(self) -> Result<T>;
}
impl<T> DbResultExt<T> for rusqlite::Result<T> {
    fn db(self) -> Result<T> {
        self.map_err(|e| match e.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Error::Busy,
            Some(ErrorCode::ConstraintViolation) => Error::Conflict,
            Some(ErrorCode::TooBig) => Error::LimitExceeded,
            _ => {
                if matches!(e, rusqlite::Error::QueryReturnedNoRows) {
                    Error::NotFound
                } else {
                    Error::Storage
                }
            }
        })
    }
}

fn harden(db: &Connection) -> Result<()> {
    db.busy_timeout(Duration::from_millis(1500)).db()?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .db()?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)
        .db()?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false)
        .db()?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)
        .db()?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_FKEY, true)
        .db()?;
    for (limit, n) in [
        (Limit::SQLITE_LIMIT_ATTACHED, 0),
        (Limit::SQLITE_LIMIT_LENGTH, (MAX_FRAME + 4096) as i32),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 65536),
        (Limit::SQLITE_LIMIT_COLUMN, 128),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 64),
        (Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 128),
        (Limit::SQLITE_LIMIT_SCHEMA, 128),
        (Limit::SQLITE_LIMIT_PARSER_DEPTH, 256),
    ] {
        db.set_limit(limit, n).db()?;
    }
    db.execute_batch("PRAGMA temp_store=MEMORY; PRAGMA cache_size=-2048;")
        .db()
}

pub(crate) fn open_sqlite(path: &Path, flags: OpenFlags) -> Result<Connection> {
    let native = host_path(path)?;
    #[cfg(windows)]
    if native
        .as_os_str()
        .to_str()
        .is_some_and(|s| s.starts_with(r"\\?\"))
    {
        return Connection::open_with_flags_and_vfs(&native, flags, "win32-longpath").db();
    }
    Connection::open_with_flags(&native, flags).db()
}

impl Store {
    /// The caller owns a private application directory and its lifetime lock.
    pub fn open(path: &Path, vault: Vault) -> Result<Self> {
        let db = open_sqlite(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        Self::init(db, vault)
    }

    pub fn memory() -> Result<Self> {
        Self::init(Connection::open_in_memory().db()?, Vault::ephemeral()?)
    }

    fn init(mut db: Connection, vault: Vault) -> Result<Self> {
        harden(&db)?;
        let app: i64 = db
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .db()?;
        let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0)).db()?;
        if version == 0 && app == 0 {
            let objects: i64 = db
                .query_row("SELECT COUNT(*) FROM sqlite_schema", [], |r| r.get(0))
                .db()?;
            if objects != 0 {
                return Err(Error::Conflict);
            }
            let tx = db.transaction().db()?;
            tx.execute_batch(include_str!("v1.sql")).db()?;
            tx.execute(
                "INSERT INTO meta VALUES ('key_check',?)",
                [vault.seal("key_check", 0, "throne")?],
            )
            .db()?;
            tx.commit().db()?;
        } else if app != APP_ID || version != SCHEMA {
            return Err(Error::VersionMismatch);
        }
        let encrypted: Vec<u8> = db
            .query_row("SELECT payload FROM meta WHERE name='key_check'", [], |r| {
                r.get(0)
            })
            .db()?;
        if vault.open::<String>("key_check", 0, &encrypted)? != "throne" {
            return Err(Error::SecretProtection);
        }
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA secure_delete=FAST; PRAGMA wal_autocheckpoint=512;").db()?;
        Ok(Self { db, vault })
    }

    pub fn defaults(&self) -> Result<()> {
        self.atomic(|| {
            if self
                .db
                .query_row("SELECT 1 FROM groups LIMIT 1", [], |_| Ok(()))
                .optional()
                .db()?
                .is_none()
            {
                self.put_group(
                    None,
                    &Group {
                        name: "Default".into(),
                        ..Group::default()
                    },
                    false,
                )?;
            }
            if self
                .db
                .query_row("SELECT 1 FROM routes LIMIT 1", [], |_| Ok(()))
                .optional()
                .db()?
                .is_none()
            {
                self.put_route(
                    None,
                    &Route {
                        name: "Default".into(),
                        ..Route::default()
                    },
                    false,
                )?;
            }
            Ok(())
        })
    }

    fn atomic<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        let tx = self.db.unchecked_transaction().db()?;
        let result = operation()?;
        tx.commit().db()?;
        Ok(result)
    }

    pub fn settings(&self) -> Result<Settings> {
        let data: Option<Vec<u8>> = self
            .db
            .query_row("SELECT payload FROM meta WHERE name='settings'", [], |r| {
                r.get(0)
            })
            .optional()
            .db()?;
        let s = if let Some(bytes) = data {
            self.vault.open("settings", 0, &bytes)?
        } else {
            Settings::default()
        };
        throne_config::validate_settings(&s)?;
        Ok(s)
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        self.atomic(|| self.put_settings(settings))
    }
    fn put_settings(&self, settings: &Settings) -> Result<()> {
        throne_config::validate_settings(settings)?;
        self.db.execute("DELETE FROM warp", []).db()?;
        if let Some(id) = settings.warp {
            if self.get_profile(id)?.1.kind != Protocol::Wireguard {
                return Err(Error::InvalidProfile);
            }
            self.db.execute("INSERT INTO warp VALUES(?)", [id]).db()?;
        }
        self.db
            .execute(
                "INSERT OR REPLACE INTO meta VALUES ('settings',?)",
                [self.vault.seal("settings", 0, settings)?],
            )
            .db()?;
        Ok(())
    }
    pub fn checkpoint(&self) -> Result<()> {
        self.db
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA optimize;")
            .db()
    }
}

fn require_row(changes: usize) -> Result<()> {
    if changes == 1 {
        Ok(())
    } else {
        Err(Error::NotFound)
    }
}

fn batch(ids: &[Id]) -> Result<()> {
    if ids.is_empty() || ids.len() > MAX_PROFILES {
        return Err(Error::LimitExceeded);
    }
    let mut unique = std::collections::HashSet::with_capacity(ids.len());
    if ids.iter().any(|id| *id < 0 || !unique.insert(*id)) {
        return Err(Error::InvalidInput);
    }
    Ok(())
}
