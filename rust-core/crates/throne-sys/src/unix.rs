use crate::{
    network::{Edit, Setting},
    process::Usage,
};
use std::{
    fs::{self, File},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    process::Child,
};
use throne_model::{Error, Result};
use zeroize::Zeroizing;

const DENY: Error = Error::PermissionDenied;
pub(crate) fn create_private(path: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        _ => Err(DENY),
    }
}
pub(crate) fn check_open_file(file: &File, strict: bool) -> Result<()> {
    let meta = file.metadata().map_err(|_| DENY)?;
    let mask = if strict { 0o077 } else { 0o022 };
    // SAFETY: geteuid takes no arguments and has no pointer preconditions.
    if meta.uid() != unsafe { libc::geteuid() }
        || !meta.is_file()
        || meta.nlink() != 1
        || meta.mode() & mask != 0
    {
        return Err(DENY);
    }
    Ok(())
}

pub(crate) fn check_private(path: &Path, dir: bool) -> Result<()> {
    let meta = path.symlink_metadata().map_err(|_| DENY)?;
    // SAFETY: geteuid takes no arguments and has no pointer preconditions.
    if meta.uid() != unsafe { libc::geteuid() }
        || (dir && (!meta.is_dir() || meta.mode() & 0o077 != 0))
        || (!dir && (!meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o022 != 0))
    {
        return Err(DENY);
    }
    Ok(())
}
pub(crate) fn commit_file(temp: &Path, final_path: &Path, _replace: bool) -> Result<()> {
    fs::rename(temp, final_path).map_err(|_| Error::Io)?;
    File::open(temp.parent().ok_or(DENY)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Io)
}

// Unix deployments rely on the private owner-only directory and key file.
pub(crate) fn protect(key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(key.to_vec()))
}
pub(crate) fn unprotect(key: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    Ok(Zeroizing::new(
        key.try_into().map_err(|_| Error::SecretProtection)?,
    ))
}

pub fn privileged() -> bool {
    // SAFETY: geteuid takes no arguments.
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    #[cfg(target_os = "linux")]
    if let Ok(s) = fs::read_to_string("/proc/self/status") {
        return s
            .lines()
            .find_map(|l| l.strip_prefix("CapEff:"))
            .and_then(|s| u64::from_str_radix(s.trim(), 16).ok())
            .is_some_and(|caps| caps & (1 << 12) != 0);
    }
    false
}
pub fn default_interface() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let routes = fs::read_to_string("/proc/net/route").ok()?;
        let mut best = None;
        for line in routes.lines().skip(1) {
            let cols = line.split_whitespace().collect::<Vec<_>>();
            if cols.len() < 8 || cols[1] != "00000000" || cols[7] != "00000000" {
                continue;
            }
            let metric = cols[6].parse::<u32>().ok()?;
            let name = std::ffi::CString::new(cols[0]).ok()?;
            // SAFETY: Interface name is NUL-terminated and borrowed for the call.
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            if index != 0 && best.is_none_or(|(n, _)| metric < n) {
                best = Some((metric, index));
            }
        }
        best.map(|(_, n)| n)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub(crate) struct Job;
impl Job {
    pub(crate) fn new(_validation: bool) -> Result<Self> {
        Ok(Self)
    }
    pub(crate) fn spawn(&self, cmd: &mut std::process::Command) -> Result<Child> {
        let mut child = cmd.spawn().map_err(|_| Error::EngineMissing)?;
        if let Err(e) = self.attach(&child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        Ok(child)
    }
    pub(crate) fn attach(&self, child: &Child) -> Result<()> {
        // SAFETY: Query the group assigned by process_group before exec.
        let group = unsafe { libc::getpgid(child.id() as libc::pid_t) };
        if group > 0 && group as u32 == child.id() {
            Ok(())
        } else {
            Err(Error::EngineExited)
        }
    }
}
pub(crate) fn usage() -> Option<Usage> {
    let mut buf = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage initializes the full struct on success.
    let usage = unsafe {
        if libc::getrusage(libc::RUSAGE_SELF, buf.as_mut_ptr()) != 0 {
            return None;
        }
        buf.assume_init()
    };
    let us = |t: libc::timeval| (t.tv_sec as u64).saturating_mul(1_000_000) + t.tv_usec as u64;
    #[cfg(target_os = "linux")]
    let rss = fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        * 1024;
    #[cfg(target_os = "macos")]
    let rss = usage.ru_maxrss as u64;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let rss = usage.ru_maxrss as u64 * 1024;
    Some(Usage {
        rss,
        cpu_micros: us(usage.ru_utime) + us(usage.ru_stime),
    })
}

pub(crate) struct Lock {
    _file: File,
}
impl Lock {
    pub(crate) fn acquire() -> Result<Self> {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .or_else(|| std::env::var_os("HOME"))
            .ok_or(DENY)?;
        let base = Path::new(&base);
        crate::check_dir(base)?;
        let path = base.join(".throne-system-proxy.lock");
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|_| DENY)?;
        check_open_file(&file, true)?;
        file.try_lock().map_err(|_| Error::Busy)?;
        Ok(Self { _file: file })
    }
}

pub fn dns_supported() -> bool {
    false
}
pub(crate) fn dns_plan() -> Result<Vec<Edit>> {
    Err(Error::Unsupported)
}
pub(crate) fn notify_proxy() {}

#[cfg(target_os = "linux")]
#[path = "gnome.rs"]
mod gnome;
#[cfg(target_os = "linux")]
pub use gnome::proxy_supported;
#[cfg(target_os = "linux")]
pub(crate) use gnome::{proxy_plan, read, write};
#[cfg(not(target_os = "linux"))]
pub fn proxy_supported() -> bool {
    false
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn proxy_plan(_: u16, _: &[String]) -> Result<Vec<Edit>> {
    Err(Error::Unsupported)
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn read(_: &Setting) -> Result<Setting> {
    Err(Error::Unsupported)
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn write(_: &Setting) -> Result<()> {
    Err(Error::Unsupported)
}
