use crate::os;
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use throne_model::{BackupInfo, Error, Result};
use throne_vault::Vault;
use zeroize::Zeroizing;

const DENY: Error = Error::PermissionDenied;
const KEY: &str = "storage.key";
const DATABASE: &str = "core.db";
pub(crate) const JOURNAL: &str = "network.journal";

pub fn default_base() -> Result<PathBuf> {
    #[cfg(windows)]
    let base = env::var_os("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(unix)]
    let base = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|s| PathBuf::from(s).join(".local/state")));
    Ok(base.ok_or(Error::Unavailable)?.join("ThroneNext"))
}

fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
    }
    #[cfg(unix)]
    {
        meta.file_type().is_symlink()
    }
}

fn os_path(path: &Path) -> Result<PathBuf> {
    throne_model::host_path(path).map_err(|e| match e {
        Error::LimitExceeded => Error::LimitExceeded,
        _ => DENY,
    })
}

fn parts(path: &Path) -> Result<()> {
    os_path(path).map(|_| ())
}

/// Reject symlinks and Windows junctions on every component, before and after creation.
fn directory(path: &Path, create: bool) -> Result<()> {
    parts(path)?;
    let mut current = PathBuf::new();
    for c in path.components() {
        current.push(c);
        if !matches!(c, Component::Normal(_)) {
            continue;
        }
        let native = os_path(&current)?;
        if create && !native.try_exists().map_err(|_| DENY)? {
            match fs::create_dir(&native) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(_) => return Err(DENY),
            }
        }
        let metadata = native.symlink_metadata().map_err(|_| DENY)?;
        if is_link(&metadata) || !metadata.is_dir() {
            return Err(DENY);
        }
    }
    Ok(())
}

pub fn check_dir(path: &Path) -> Result<()> {
    directory(path, false)
}
pub fn checked_file(path: &Path) -> Result<()> {
    parts(path)?;
    check_dir(path.parent().ok_or(DENY)?)?;
    if !regular(path)? {
        return Err(Error::NotFound);
    }
    Ok(())
}

fn regular(path: &Path) -> Result<bool> {
    let native = os_path(path)?;
    let meta = match native.symlink_metadata() {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(DENY),
    };
    if !meta.is_file() || is_link(&meta) {
        return Err(DENY);
    }
    Ok(true)
}

fn sqlite_files(path: &Path, private: bool) -> Result<()> {
    for suffix in ["", "-shm", "-wal", "-journal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let name = Path::new(&name);
        if regular(name)? && private {
            os::check_private(name, false)?;
        }
    }
    Ok(())
}
pub fn checked_database(path: &Path) -> Result<()> {
    checked_file(path)?;
    sqlite_files(path, false)
}

struct Data {
    base: PathBuf,
    root: PathBuf,
    key: Zeroizing<[u8; 32]>,
    _lock: File,
}

/// The lock and encryption key live as long as any user of the directory.
#[derive(Clone)]
pub struct StateDir(Arc<Data>);

const SESSION_PREFIX: &str = "session-";
const SESSION_MARKER: &str = ".throne-session";
const SESSION_RAND: usize = 24;

/// Session state is private to one engine instance. Its directory holds
/// the owner lock alive until the temporary files have been removed.
pub struct RunDir {
    _dir: tempfile::TempDir,
    path: PathBuf,
    _owner: StateDir,
}
impl RunDir {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn create_file(path: &Path, exclusive: bool) -> Result<File> {
    let native = os_path(path)?;
    let mut opts = OpenOptions::new();
    opts.write(true)
        .read(true)
        .create(true)
        .create_new(exclusive);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(&native).map_err(|_| Error::Io)?;
    os::check_open_file(&file, true)?;
    Ok(file)
}

fn read_file(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let native = os_path(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(&native).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Error::NotFound,
        _ => DENY,
    })?;
    os::check_open_file(&file, true)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Io)?;
    if bytes.len() > max || bytes.is_empty() {
        return Err(Error::SecretProtection);
    }
    Ok(bytes)
}

fn persist(root: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    write_atomic(root, name, bytes, false)
}

fn write_atomic(root: &Path, name: &str, bytes: &[u8], replace: bool) -> Result<()> {
    let temp = root.join(format!("{name}.new"));
    let final_path = root.join(name);
    if regular(&final_path)? != replace {
        return Err(Error::Conflict);
    }
    if replace {
        os::check_private(&final_path, false)?;
    }
    if regular(&temp)? {
        os::check_private(&temp, false)?;
        fs::remove_file(os_path(&temp)?).map_err(|_| Error::Io)?;
    }
    let mut file = create_file(&temp, true)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::Io)?;
    drop(file);
    os::commit_file(&temp, &final_path, replace)
}

impl StateDir {
    pub fn open(base: &Path) -> Result<Self> {
        directory(base, true)?;
        let root = base.join("core-v1");
        let root_native = os_path(&root)?;
        if !root_native.try_exists().map_err(|_| DENY)? {
            os::create_private(&root)?;
        }
        check_dir(&root)?;
        os::check_private(&root, true)?;
        let lock = root.join("owner.lock");
        regular(&lock)?;
        let lock = create_file(&lock, false)?;
        lock.try_lock().map_err(|_| Error::Busy)?;
        sqlite_files(&root.join(DATABASE), true)?;
        let path = root.join(KEY);
        let key = if regular(&path)? {
            let encoded = read_file(&path, 16384)?;
            os::unprotect(&encoded)?
        } else {
            let existing_state = [
                DATABASE,
                "core.db-wal",
                "core.db-shm",
                "core.db-journal",
                JOURNAL,
            ]
            .iter()
            .try_fold(false, |found, name| Ok(found || regular(&root.join(name))?))?;
            if existing_state
                || fs::read_dir(&root_native).map_err(|_| DENY)?.any(|e| {
                    e.map_or(true, |f| {
                        f.file_name().to_string_lossy().starts_with("copy-")
                    })
                })
            {
                return Err(Error::SecretProtection);
            }
            let mut key = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *key).map_err(|_| Error::SecretProtection)?;
            let encoded = os::protect(&key)?;
            persist(&root, KEY, &encoded)?;
            key
        };
        let state = Self(Arc::new(Data {
            base: base.into(),
            root,
            key,
            _lock: lock,
        }));
        state.reap_sessions();
        Ok(state)
    }

    pub fn vault(&self) -> Vault {
        Vault::new(self.0.key.clone())
    }
    pub fn database(&self) -> PathBuf {
        self.0.root.join(DATABASE)
    }
    pub fn base(&self) -> &Path {
        &self.0.base
    }
    /// A separate private directory, never shared with the packaged engines.
    pub fn rule_store(&self) -> Result<PathBuf> {
        check_dir(&self.0.root)?;
        os::check_private(&self.0.root, true)?;
        let dir = self.0.root.join("rules");
        if dir.to_str().ok_or(DENY)?.contains('$') {
            return Err(DENY);
        }
        let dir_native = os_path(&dir)?;
        if !dir_native.try_exists().map_err(|_| DENY)? {
            os::create_private(&dir)?;
        }
        check_dir(&dir)?;
        os::check_private(&dir, true)?;
        Ok(dir)
    }
    /// A forced exit skips TempDir::drop. Reclaim only sessions bearing a
    /// valid marker for this database key and exact random directory name.
    /// Recovery of OS settings must still run when a stale folder is locked.
    fn reap_sessions(&self) {
        let Ok(root_native) = os_path(&self.0.root) else {
            return;
        };
        let Ok(entries) = fs::read_dir(&root_native) else {
            return;
        };
        for entry in entries.take(2048).flatten() {
            let file = entry.file_name();
            let Some(name) = file.to_str() else { continue };
            if name.strip_prefix(SESSION_PREFIX).is_some_and(|suffix| {
                suffix.len() == SESSION_RAND && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
            }) {
                let _ = self.reap_session(name);
            }
        }
    }

    fn reap_session(&self, name: &str) -> Result<()> {
        let dir = self.0.root.join(name);
        if dir.parent() != Some(self.0.root.as_path()) {
            return Err(DENY);
        }
        check_dir(&dir)?;
        os::check_private(&dir, true)?;
        let marker = dir.join(SESSION_MARKER);
        let proof = read_file(&marker, 1024)?;
        let expected: String = self.vault().open("session", 0, &proof)?;
        if expected != name {
            return Err(DENY);
        }

        // Validate the entire tree first. Remove the proof last so a sharing
        // violation while an engine exits can be retried at the next open.
        let mut dirs = vec![dir];
        let mut files = Vec::new();
        let mut index = 0;
        while index < dirs.len() {
            let dir_native = os_path(&dirs[index])?;
            for entry in fs::read_dir(&dir_native).map_err(|_| DENY)? {
                if dirs.len() + files.len() >= 1024 {
                    return Err(Error::LimitExceeded);
                }
                let entry = entry.map_err(|_| DENY)?;
                let entry_name = entry.file_name();
                let is_marker = index == 0
                    && entry_name.to_str().is_some_and(|n| {
                        if cfg!(windows) {
                            n.eq_ignore_ascii_case(SESSION_MARKER)
                        } else {
                            n == SESSION_MARKER
                        }
                    });
                if is_marker {
                    continue;
                }
                let path = dirs[index].join(entry_name);
                let native = os_path(&path)?;
                let meta = native.symlink_metadata().map_err(|_| DENY)?;
                if is_link(&meta) {
                    return Err(DENY);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if meta.dev() != self.0.root.symlink_metadata().map_err(|_| DENY)?.dev() {
                        return Err(DENY);
                    }
                }
                if meta.is_dir() {
                    dirs.push(path);
                } else if meta.is_file() {
                    files.push(path);
                } else {
                    return Err(DENY);
                }
            }
            index += 1;
        }
        for file in files {
            checked_file(&file)?;
            fs::remove_file(os_path(&file)?).map_err(|_| Error::Io)?;
        }
        for d in dirs.iter().skip(1).rev() {
            check_dir(d)?;
            fs::remove_dir(os_path(d)?).map_err(|_| Error::Io)?;
        }
        checked_file(&marker)?;
        fs::remove_file(os_path(&marker)?).map_err(|_| Error::Io)?;
        fs::remove_dir(os_path(&dirs[0])?).map_err(|_| Error::Io)
    }

    pub fn session(&self) -> Result<RunDir> {
        check_dir(&self.0.root)?;
        os::check_private(&self.0.root, true)?;
        // The Tailscale endpoint calls os.ExpandEnv on state_directory.
        if self.0.root.to_str().ok_or(DENY)?.contains('$') {
            return Err(DENY);
        }
        let mut builder = tempfile::Builder::new();
        builder.prefix(SESSION_PREFIX).rand_bytes(SESSION_RAND);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let dir = builder
            .tempdir_in(os_path(&self.0.root)?)
            .map_err(|_| Error::Io)?;
        let name = dir
            .path()
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(DENY)?;
        let path = self.0.root.join(name);
        check_dir(&path)?;
        os::check_private(&path, true)?;
        let proof = self.vault().seal("session", 0, name)?;
        persist(&path, SESSION_MARKER, &proof)?;
        Ok(RunDir {
            _dir: dir,
            path,
            _owner: self.clone(),
        })
    }
    pub fn backup(&self, at: i64) -> Result<PathBuf> {
        if at < 0 {
            return Err(Error::InvalidInput);
        }
        let path = self.0.root.join(format!("copy-{at}.db"));
        sqlite_files(&path, true)?;
        if regular(&path)? || regular(&path.with_extension("proof"))? {
            return Err(Error::Conflict);
        }
        Ok(path)
    }
    pub fn publish_backup(&self, at: i64, proof: &[u8]) -> Result<BackupInfo> {
        if proof.len() > 1024 || proof.is_empty() || at < 0 {
            return Err(Error::InvalidInput);
        }
        let path = self.0.root.join(format!("copy-{at}.db"));
        checked_file(&path)?;
        os::check_private(&path, false)?;
        let bytes = os_path(&path)?.metadata().map_err(|_| Error::Io)?.len();
        persist(&self.0.root, &format!("copy-{at}.proof"), proof)?;
        Ok(BackupInfo { at, bytes })
    }
    pub fn snapshot(&self, at: i64) -> Result<(PathBuf, Zeroizing<Vec<u8>>)> {
        if at < 0 {
            return Err(Error::InvalidInput);
        }
        let path = self.0.root.join(format!("copy-{at}.db"));
        checked_file(&path)?;
        os::check_private(&path, false)?;
        let proof = read_file(&path.with_extension("proof"), 1024)?;
        Ok((path, proof))
    }
    pub fn backups(&self) -> Result<Vec<BackupInfo>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(os_path(&self.0.root)?).map_err(|_| Error::Io)? {
            let entry = entry.map_err(|_| Error::Io)?;
            let name = entry.file_name();
            let Some(at) = name
                .to_str()
                .and_then(|s| s.strip_prefix("copy-"))
                .and_then(|s| s.strip_suffix(".proof"))
                .and_then(|s| s.parse::<i64>().ok())
                .filter(|at| *at >= 0)
            else {
                continue;
            };
            if name != std::ffi::OsStr::new(&format!("copy-{at}.proof")) {
                continue;
            }
            let proof_path = self.0.root.join(&name);
            let path = proof_path.with_extension("db");
            if regular(&proof_path)? && regular(&path)? {
                let bytes = os_path(&path)?.metadata().map_err(|_| Error::Io)?.len();
                out.push(BackupInfo { at, bytes });
                if out.len() > 4096 {
                    return Err(Error::LimitExceeded);
                }
            }
        }
        out.sort_unstable_by_key(|b| std::cmp::Reverse(b.at));
        Ok(out)
    }
    pub fn pending(&self) -> Result<bool> {
        regular(&self.0.root.join(JOURNAL))
    }
    pub(crate) fn journal(&self) -> Result<Zeroizing<Vec<u8>>> {
        read_file(&self.0.root.join(JOURNAL), 1024 * 1024)
    }
    pub(crate) fn save_journal(&self, bytes: &[u8], replace: bool) -> Result<()> {
        if bytes.len() > 1024 * 1024 {
            return Err(Error::LimitExceeded);
        }
        write_atomic(&self.0.root, JOURNAL, bytes, replace)
    }
    pub(crate) fn clear_journal(&self) -> Result<()> {
        let path = self.0.root.join(JOURNAL);
        if !regular(&path)? {
            return Err(Error::RecoveryRequired);
        }
        fs::remove_file(os_path(&path)?).map_err(|_| Error::Io)?;
        #[cfg(unix)]
        File::open(&self.0.root)
            .and_then(|f| f.sync_all())
            .map_err(|_| Error::Io)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_lock_key_reopen_and_no_regeneration() {
        let temp = tempfile::tempdir().unwrap();
        let state = StateDir::open(temp.path()).unwrap();
        let msg = state.vault().seal("test", 0, "ok").unwrap();
        assert!(matches!(StateDir::open(temp.path()), Err(Error::Busy)));
        drop(state);
        let state = StateDir::open(temp.path()).unwrap();
        assert_eq!(state.vault().open::<String>("test", 0, &msg).unwrap(), "ok");
        let path = state.database();
        let key = path.with_file_name(KEY);
        drop(state);
        fs::remove_file(key).unwrap();
        create_file(&path, true).unwrap();
        assert!(matches!(
            StateDir::open(temp.path()),
            Err(Error::SecretProtection)
        ));
        fs::remove_file(&path).unwrap();
        // Orphaned SQLite sidecar files must also block key regeneration (XCORE-11).
        for sidecar in ["core.db-wal", "core.db-shm", "core.db-journal"] {
            let orphan = path.with_file_name(sidecar);
            create_file(&orphan, true).unwrap();
            assert!(matches!(
                StateDir::open(temp.path()),
                Err(Error::SecretProtection)
            ));
            fs::remove_file(&orphan).unwrap();
        }
    }

    #[test]
    fn distinct_private_sessions_clean_up_at_drop() {
        let temp = tempfile::tempdir().unwrap();
        let state = StateDir::open(temp.path()).unwrap();
        let a = state.session().unwrap();
        let b = state.session().unwrap();
        assert_ne!(a.path(), b.path());
        let path = a.path().to_path_buf();
        assert!(path.starts_with(temp.path().join("core-v1")));
        fs::write(path.join("state"), "fixture").unwrap();
        drop(a);
        assert!(!path.exists());
        assert!(b.path().exists());
        let state = StateDir::open(&temp.path().join("$HOME")).unwrap();
        assert!(state.session().is_err());
    }

    #[test]
    fn stale_sessions_require_a_matching_proof_and_no_links() {
        let temp = tempfile::tempdir().unwrap();
        let state = StateDir::open(temp.path()).unwrap();
        let stale = state.session().unwrap()._dir.keep();
        let second = state.session().unwrap()._dir.keep();
        let foreign = state.session().unwrap()._dir.keep();
        let backup = state.0.root.join("session-foreign");
        fs::create_dir(&backup).unwrap();
        fs::create_dir(stale.join("nested")).unwrap();
        fs::write(stale.join("nested/state"), "test").unwrap();
        fs::copy(stale.join(SESSION_MARKER), foreign.join(SESSION_MARKER)).unwrap();
        fs::remove_file(second.join(SESSION_MARKER)).unwrap();
        #[cfg(unix)]
        let linked = {
            let path = state.session().unwrap()._dir.keep();
            std::os::unix::fs::symlink(&backup, path.join("link")).unwrap();
            path
        };
        drop(state);
        let _reopened = StateDir::open(temp.path()).unwrap();
        assert!(!stale.exists());
        for dir in [second, foreign, backup] {
            assert!(dir.exists());
        }
        #[cfg(unix)]
        assert!(linked.exists());
    }

    #[test]
    fn unsafe_paths_are_rejected() {
        assert!(check_dir(Path::new("../")).is_err());
        let temp = tempfile::tempdir().unwrap();
        assert!(check_dir(&temp.path().join("..")).is_err());
        assert!(checked_file(temp.path()).is_err());
        #[cfg(windows)]
        for path in [
            r"\\host\share\db",
            r"\\?\UNC\host\share\db",
            r"\\?\C:\foo\..\bar",
            r"C:\NUL.txt",
            r"C:\CLOCK$",
            r"C:\file:stream",
            r"C:\folder.\p",
        ] {
            assert!(parts(Path::new(path)).is_err());
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(temp.path(), temp.path().join("escape")).unwrap();
            assert!(check_dir(&temp.path().join("escape")).is_err());
        }
    }

    #[test]
    fn long_data_dir_full_lifecycle() {
        let temp = tempfile::tempdir().unwrap();
        let mut base = temp.path().to_path_buf();
        let mut depth = 0usize;
        while base.to_str().unwrap().len() < 260 {
            base.push(format!("nested-dir-{depth:02}-{}", "x".repeat(28)));
            depth += 1;
        }
        assert!(base.to_str().unwrap().len() >= 260);

        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Ok(native) = throne_model::host_path(&self.0) {
                    let _ = fs::remove_dir_all(native);
                }
            }
        }
        let _cleanup = Cleanup(base.clone());

        let state = StateDir::open(&base).unwrap();
        let sealed = state.vault().seal("long", 1, "payload").unwrap();
        assert_eq!(
            state.vault().open::<String>("long", 1, &sealed).unwrap(),
            "payload"
        );

        let rules = state.rule_store().unwrap();
        assert!(rules.starts_with(base.join("core-v1")));
        assert!(check_dir(&rules).is_ok());

        let session = state.session().unwrap();
        assert!(session.path().starts_with(base.join("core-v1")));
        let marker = session.path().join("state");
        fs::write(os_path(&marker).unwrap(), b"ok").unwrap();
        let session_path = session.path().to_path_buf();
        drop(session);
        assert!(!os_path(&session_path).unwrap().exists());

        state.save_journal(b"journal-data", false).unwrap();
        assert!(state.pending().unwrap());
        assert_eq!(&*state.journal().unwrap(), b"journal-data");
        state.clear_journal().unwrap();
        assert!(!state.pending().unwrap());

        let backup_path = state.backup(42).unwrap();
        fs::write(os_path(&backup_path).unwrap(), b"snapshot").unwrap();
        let info = state.publish_backup(42, b"proof-bytes").unwrap();
        assert_eq!(info.at, 42);
        assert_eq!(info.bytes, 8);
        assert_eq!(state.backups().unwrap().len(), 1);
        let (snap_path, proof) = state.snapshot(42).unwrap();
        assert_eq!(snap_path, backup_path);
        assert_eq!(&*proof, b"proof-bytes");

        drop(state);
        let reopened = StateDir::open(&base).unwrap();
        assert_eq!(
            reopened.vault().open::<String>("long", 1, &sealed).unwrap(),
            "payload"
        );
        assert_eq!(reopened.backups().unwrap().len(), 1);
    }
}
