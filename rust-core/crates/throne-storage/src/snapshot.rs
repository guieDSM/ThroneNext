//! Same-installation recovery. Authenticate the complete SQLite image, including
//! its unencrypted indexes, before asking SQLite to parse it.
use crate::{APP_ID, DbResultExt, SCHEMA, Store, harden, open_sqlite, otp};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension,
    backup::{Backup, StepResult},
    params, params_from_iter,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::Read,
    path::Path,
};
use throne_model::*;

const CORRUPT: Error = Error::SecretProtection;
const MAX_SIZE: u64 = 4 * 1024 * 1024 * 1024;

fn standalone(path: &Path) -> Result<()> {
    host_path(path)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let native = host_path(Path::new(&sidecar))?;
        match native.symlink_metadata() {
            Ok(_) => return Err(Error::Conflict),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err(Error::Io),
        }
    }
    Ok(())
}

fn fingerprint(path: &Path) -> Result<(File, [u8; 32])> {
    standalone(path)?;
    let native = host_path(path)?;
    let meta = native.symlink_metadata().map_err(|_| Error::Io)?;
    if !meta.is_file() || meta.len() > MAX_SIZE {
        return Err(Error::LimitExceeded);
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ excludes concurrent writers and replacement.
        // FILE_FLAG_OPEN_REPARSE_POINT prevents following a swapped symlink.
        opts.share_mode(1).custom_flags(0x0020_0000);
    }
    let mut file = opts.open(&native).map_err(|_| Error::Io)?;
    let opened = file.metadata().map_err(|_| Error::Io)?;
    if !opened.is_file() || opened.len() != meta.len() {
        return Err(Error::Conflict);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if opened.file_attributes() & 0x0400 != 0 {
            return Err(Error::PermissionDenied);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err(Error::Conflict);
        }
    }
    let mut digest = Sha256::new();
    let mut buf = vec![0; 65536];
    let mut read = 0;
    loop {
        let n = file.read(&mut buf).map_err(|_| Error::Io)?;
        if n == 0 {
            break;
        }
        read += n as u64;
        if read > meta.len() {
            return Err(Error::Conflict);
        }
        digest.update(&buf[..n]);
    }
    if read != meta.len() {
        return Err(Error::Conflict);
    }
    Ok((file, digest.finalize().into()))
}

fn verify_schema(source: &Connection) -> Result<()> {
    let app: i64 = source
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .db()?;
    let version: i64 = source
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .db()?;
    if (app, version) != (APP_ID, SCHEMA) {
        return Err(Error::VersionMismatch);
    }
    let expected = Connection::open_in_memory().db()?;
    expected.execute_batch(include_str!("v1.sql")).db()?;
    let schema = |c: &Connection| -> Result<Vec<(String, String)>> {
        c.prepare(
            "SELECT name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'
                ORDER BY name LIMIT 129",
        )
        .db()?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .db()?
        .collect::<rusqlite::Result<Vec<_>>>()
        .db()
    };
    if schema(source)? != schema(&expected)? {
        return Err(Error::VersionMismatch);
    }
    let ok: String = source
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
        .db()?;
    if ok != "ok" {
        return Err(Error::Storage);
    }
    Ok(())
}

struct SnapshotCleanup<'a> {
    path: &'a Path,
    committed: bool,
}

impl<'a> SnapshotCleanup<'a> {
    fn new(path: &'a Path) -> Self {
        Self {
            path,
            committed: false,
        }
    }
    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for SnapshotCleanup<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut candidate = self.path.as_os_str().to_os_string();
            candidate.push(suffix);
            if let Ok(native) = host_path(Path::new(&candidate)) {
                let _ = std::fs::remove_file(native);
            }
        }
    }
}

impl Store {
    pub fn backup(&self, path: &Path) -> Result<()> {
        standalone(path)?;
        let native = host_path(path)?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&native).map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => Error::Conflict,
            _ => Error::Io,
        })?;
        // Declared before `dest` and after `file` is created; we explicitly
        // close `file` before error return by binding `cleanup` first via block.
        let mut cleanup = SnapshotCleanup::new(path);
        let write_result = (|| -> Result<()> {
            let file = file;
            let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW;
            let mut dest = open_sqlite(path, flags)?;
            harden(&dest)?;
            {
                let copy = Backup::new(&self.db, &mut dest).db()?;
                loop {
                    match copy.step(512).db()? {
                        StepResult::Done => break,
                        StepResult::More => continue,
                        StepResult::Busy | StepResult::Locked => return Err(Error::Busy),
                        _ => return Err(Error::Storage),
                    }
                }
            }
            dest.execute_batch("PRAGMA journal_mode=DELETE;").db()?;
            dest.close().map_err(|_| Error::Storage)?;
            file.sync_all().map_err(|_| Error::Io)?;
            standalone(path)
        })();
        if write_result.is_ok() {
            cleanup.commit();
        }
        write_result
    }

    pub fn create_snapshot(&self, path: &Path, at: i64) -> Result<Vec<u8>> {
        if at < 0 {
            return Err(Error::InvalidInput);
        }
        self.backup(path)?;
        let mut cleanup = SnapshotCleanup::new(path);
        let proof = (|| -> Result<Vec<u8>> {
            let (_file, digest) = fingerprint(path)?;
            self.vault.seal("snapshot", at, &digest)
        })()?;
        cleanup.commit();
        Ok(proof)
    }

    /// The caller holds the state-directory lock. The undo snapshot is
    /// required after source validation and before the first live write.
    pub fn restore_snapshot<T>(
        &self,
        path: &Path,
        at: i64,
        proof: &[u8],
        parts: &[BackupPart],
        undo: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        if at < 0
            || parts.is_empty()
            || parts.len() > BackupPart::ALL.len()
            || parts
                .iter()
                .enumerate()
                .any(|(i, p)| parts[..i].contains(p))
        {
            return Err(Error::InvalidInput);
        }
        let expected: [u8; 32] = self.vault.open("snapshot", at, proof)?;
        let (_guard, hash) = fingerprint(path)?;
        if hash != expected {
            return Err(CORRUPT);
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let source = open_sqlite(path, flags)?;
        harden(&source)?;
        source.execute_batch("PRAGMA query_only=ON; BEGIN;").db()?;
        verify_schema(&source)?;
        let key: Vec<u8> = source
            .query_row("SELECT payload FROM meta WHERE name='key_check'", [], |r| {
                r.get(0)
            })
            .db()?;
        if self.vault.open::<String>("key_check", 0, &key)? != "throne" {
            return Err(CORRUPT);
        }
        let before = undo()?;
        self.atomic(|| self.replace(&source, parts))?;
        Ok(before)
    }

    fn replace(&self, src: &Connection, parts: &[BackupPart]) -> Result<()> {
        use BackupPart::*;
        let replace = |table: &str| -> Result<()> {
            // Only fixed identifiers from the calls below can reach SQL.
            self.db.execute(&format!("DELETE FROM {table}"), []).db()?;
            let mut get = src.prepare(&format!("SELECT * FROM {table}")).db()?;
            let cols = get.column_count();
            let marks = vec!["?"; cols].join(",");
            let mut add = self
                .db
                .prepare(&format!("INSERT INTO {table} VALUES({marks})"))
                .db()?;
            let mut rows = get.query([]).db()?;
            while let Some(r) = rows.next().db()? {
                let params = (0..cols)
                    .map(|i| r.get_ref(i))
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .db()?;
                add.execute(params_from_iter(params)).db()?;
            }
            Ok(())
        };
        let mut sequences = Vec::new();
        if parts.contains(&Routes) {
            self.db.execute("DELETE FROM routes", []).db()?;
        }
        if parts.contains(&Profiles) {
            if !parts.contains(&Traffic) {
                self.db.execute_batch("CREATE TEMP TABLE saved_totals(id INTEGER PRIMARY KEY, upload INTEGER,download INTEGER);
                    INSERT INTO saved_totals SELECT id,upload,download FROM profiles;").db()?;
            }
            for table in [
                "groups",
                "profiles",
                "group_refs",
                "chain_refs",
                "selector_refs",
            ] {
                replace(table)?;
            }
            if !parts.contains(&Traffic) {
                self.db.execute_batch("UPDATE profiles SET upload=0,download=0;
                    UPDATE profiles SET upload=s.upload,download=s.download FROM saved_totals s WHERE s.id=profiles.id;
                    DROP TABLE saved_totals;").db()?;
            }
            sequences.extend(["groups", "profiles"]);
            self.db
                .execute("DELETE FROM meta WHERE name GLOB 'selector/*'", [])
                .db()?;
            let mut query = src
                .prepare(
                    "SELECT owner,payload FROM selector_refs JOIN meta ON name='selector/'||owner",
                )
                .db()?;
            let mut rows = query.query([]).db()?;
            while let Some(row) = rows.next().db()? {
                let id = row.get::<_, Id>(0).db()?;
                let data = row.get::<_, Vec<u8>>(1).db()?;
                let values: Vec<SelectorUsage> = self.vault.open("selector", id, &data)?;
                self.put_history(id, &values)?;
            }
            for g in self.groups()? {
                if g.count as usize > MAX_PROFILES {
                    return Err(Error::LimitExceeded);
                }
                self.get_group(g.id)?;
                let mut query = self
                    .db
                    .prepare_cached("SELECT id FROM profiles WHERE gid=?")
                    .db()?;
                let mut rows = query.query([g.id]).db()?;
                while let Some(row) = rows.next().db()? {
                    self.get_profile(row.get(0).db()?)?;
                }
            }
        }
        if parts.contains(&Routes) {
            replace("routes")?;
            replace("route_refs")?;
            for r in self.routes()? {
                self.get_route(r.id)?;
            }
            sequences.push("routes");
        }
        if parts.contains(&Settings) {
            let settings: Option<Vec<u8>> = src
                .query_row("SELECT payload FROM meta WHERE name='settings'", [], |r| {
                    r.get(0)
                })
                .optional()
                .db()?;
            let settings = settings
                .map(|b| self.vault.open("settings", 0, &b))
                .transpose()?
                .unwrap_or_default();
            self.put_settings(&settings)?;
        }
        if parts.contains(&Traffic) {
            replace("traffic")?;
            if !parts.contains(&Profiles) {
                self.db
                    .execute("UPDATE profiles SET upload=0,download=0", [])
                    .db()?;
                let mut set = self
                    .db
                    .prepare("UPDATE profiles SET upload=?,download=? WHERE id=?")
                    .db()?;
                let mut query = src
                    .prepare("SELECT upload,download,id FROM profiles")
                    .db()?;
                let mut rows = query.query([]).db()?;
                while let Some(row) = rows.next().db()? {
                    set.execute(params![
                        row.get::<_, u64>(0).db()?,
                        row.get::<_, u64>(1).db()?,
                        row.get::<_, Id>(2).db()?
                    ])
                    .db()?;
                }
            }
        }
        if parts.contains(&Otp) {
            let mut counters = HashMap::new();
            for info in self
                .list_otp()?
                .into_iter()
                .filter(|e| e.kind == OtpKind::Hotp)
            {
                let e = self.get_otp(info.id)?;
                let hash = Sha256::digest(&*otp::key(&e)?);
                let n = counters.entry(hash).or_insert(0);
                *n = (*n).max(e.counter);
            }
            replace("otp")?;
            sequences.push("otp");
            for info in self.list_otp()? {
                let mut entry = self.get_otp(info.id)?;
                let key = otp::key(&entry)?;
                if entry.kind == OtpKind::Hotp
                    && let Some(&n) = counters.get(&Sha256::digest(&*key))
                    && entry.counter < n
                {
                    entry.counter = n;
                    self.put_otp(Some(info.id), &entry, false)?;
                }
            }
        }
        if parts.len() == BackupPart::ALL.len() {
            replace("legacy")?;
            self.db
                .execute("DELETE FROM meta WHERE name='migration'", [])
                .db()?;
            if let Some(report) = src
                .query_row("SELECT payload FROM meta WHERE name='migration'", [], |r| {
                    r.get::<_, Vec<u8>>(0)
                })
                .optional()
                .db()?
            {
                self.vault.open::<Migration>("migration", 0, &report)?;
                self.db
                    .execute("INSERT INTO meta VALUES('migration',?)", [report])
                    .db()?;
            }
        }
        for table in sequences {
            let Some(high) = src
                .query_row(
                    "SELECT seq FROM sqlite_sequence WHERE name=?",
                    [table],
                    |r| r.get::<_, i64>(0),
                )
                .optional()
                .db()?
            else {
                continue;
            };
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
        }
        let unsafe_ref:bool=self.db.query_row("SELECT EXISTS(
            SELECT 1 FROM chain_refs c JOIN profiles p ON p.id=c.target WHERE p.kind IN ('chain','autoselector')
            UNION ALL SELECT 1 FROM group_refs g JOIN profiles p ON p.id=g.target WHERE p.kind IN ('chain','autoselector')
            UNION ALL SELECT 1 FROM warp w JOIN profiles p ON p.id=w.id WHERE p.kind<>'wireguard')",[],|r|r.get(0)).db()?;
        if unsafe_ref {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}
