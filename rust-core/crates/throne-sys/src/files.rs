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

fn parts(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(DENY);
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        if !matches!(path.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)))
        {
            return Err(DENY);
        }
    }
    for c in path.components() {
        if matches!(c, Component::ParentDir | Component::CurDir) {
            return Err(DENY);
        }
        #[cfg(windows)]
        if let Component::Normal(s) = c {
            let s = s.to_str().ok_or(DENY)?;
            if s.contains([':', '\0']) || s.ends_with([' ', '.']) {
                return Err(DENY);
            }
            let stem = s
                .split('.')
                .next()
                .unwrap_or_default()
                .trim()
                .to_ascii_uppercase();
            if matches!(
                stem.as_str(),
                "CON" | "AUX" | "PRN" | "NUL" | "CONIN$" | "CONOUT$"
            ) || ["COM", "LPT"].iter().any(|prefix| {
                stem.strip_prefix(prefix).is_some_and(|end| {
                    end.chars().count() == 1 && end.chars().all(char::is_numeric)
                })
            }) {
                return Err(DENY);
            }
        }
    }
    Ok(())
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
        if create && !current.try_exists().map_err(|_| DENY)? {
            match fs::create_dir(&current) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(_) => return Err(DENY),
            }
        }
        let metadata = current.symlink_metadata().map_err(|_| DENY)?;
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
    let meta = match path.symlink_metadata() {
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

/// Only endpoint state is written here. A session gets a new, empty directory
/// even when a previous engine died before its state could be removed.
pub struct RunDir(tempfile::TempDir);
impl RunDir {
    pub fn path(&self) -> &Path {
        self.0.path()
    }
}

fn create_file(path: &Path, exclusive: bool) -> Result<File> {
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
    let file = opts.open(path).map_err(|_| Error::Io)?;
    if !regular(path)? {
        return Err(DENY);
    }
    os::check_private(path, false)?;
    Ok(file)
}

fn read_file(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    if !regular(path)? {
        return Err(Error::NotFound);
    }
    os::check_private(path, false)?;
    let mut bytes = Zeroizing::new(Vec::new());
    File::open(path)
        .and_then(|f| f.take(max as u64 + 1).read_to_end(&mut bytes))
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
        fs::remove_file(&temp).map_err(|_| Error::Io)?;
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
        if !root.try_exists().map_err(|_| DENY)? {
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
            if regular(&root.join(DATABASE))?
                || regular(&root.join(JOURNAL))?
                || fs::read_dir(&root).map_err(|_| DENY)?.any(|e| {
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
        Ok(Self(Arc::new(Data {
            base: base.into(),
            root,
            key,
            _lock: lock,
        })))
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
        if !dir.try_exists().map_err(|_| DENY)? {
            os::create_private(&dir)?;
        }
        check_dir(&dir)?;
        os::check_private(&dir, true)?;
        Ok(dir)
    }
    pub fn session(&self) -> Result<RunDir> {
        check_dir(&self.0.root)?;
        os::check_private(&self.0.root, true)?;
        // The Tailscale endpoint calls os.ExpandEnv on state_directory.
        if self.0.root.to_str().ok_or(DENY)?.contains('$') {
            return Err(DENY);
        }
        let mut builder = tempfile::Builder::new();
        builder.prefix("session-").rand_bytes(24);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let dir = builder.tempdir_in(&self.0.root).map_err(|_| Error::Io)?;
        check_dir(dir.path())?;
        os::check_private(dir.path(), true)?;
        Ok(RunDir(dir))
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
        let bytes = path.metadata().map_err(|_| Error::Io)?.len();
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
        for entry in fs::read_dir(&self.0.root).map_err(|_| Error::Io)? {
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
            let path = entry.path().with_extension("db");
            if regular(&entry.path())? && regular(&path)? {
                let bytes = path.metadata().map_err(|_| Error::Io)?.len();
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
        fs::remove_file(path).map_err(|_| Error::Io)?;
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
    fn unsafe_paths_are_rejected() {
        assert!(check_dir(Path::new("../")).is_err());
        let temp = tempfile::tempdir().unwrap();
        assert!(check_dir(&temp.path().join("..")).is_err());
        assert!(checked_file(temp.path()).is_err());
        #[cfg(windows)]
        for path in [
            r"\\host\share\db",
            r"C:\NUL.txt",
            r"C:\file:stream",
            r"\\?\C:\foo",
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
}
