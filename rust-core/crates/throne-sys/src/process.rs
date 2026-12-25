use crate::os;
use std::process::{Child, Command};
use throne_model::Result;

/// CLI entry points carrying credentials only accept inherited pipe handles.
/// The parent must keep their other ends private.
pub fn require_pipes() -> Result<()> {
    #[cfg(windows)]
    let valid = {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};
        [
            std::io::stdin().as_raw_handle(),
            std::io::stdout().as_raw_handle(),
        ]
        .into_iter()
        .all(|handle| {
            // SAFETY: Process standard handles remain borrowed for this query.
            unsafe { GetFileType(handle) == FILE_TYPE_PIPE }
        })
    };
    #[cfg(unix)]
    let valid = {
        use std::os::{fd::AsFd, unix::fs::FileTypeExt};
        let input = std::io::stdin();
        let output = std::io::stdout();
        [input.as_fd(), output.as_fd()].into_iter().all(|fd| {
            fd.try_clone_to_owned()
                .and_then(|owned| std::fs::File::from(owned).metadata())
                .is_ok_and(|meta| meta.file_type().is_fifo())
        })
    };
    if valid {
        Ok(())
    } else {
        Err(throne_model::Error::PermissionDenied)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    pub rss: u64,
    pub cpu_micros: u64,
}
pub fn usage() -> Option<Usage> {
    os::usage()
}

pub struct ProcessGroup(os::Job);
impl ProcessGroup {
    pub fn new() -> Result<Self> {
        Ok(Self(os::Job::new(false)?))
    }
    /// Windows limits checker commit size separately from live sessions.
    pub fn validation() -> Result<Self> {
        Ok(Self(os::Job::new(true)?))
    }
    pub fn spawn(&self, cmd: &mut Command) -> Result<Child> {
        self.0.spawn(cmd)
    }
    pub fn attach(&self, child: &Child) -> Result<()> {
        self.0.attach(child)
    }
}

/// Used only for an absolute, trusted executable. Omit inherited proxy settings,
/// loader overrides, tokens and engine-specific variables.
pub fn configure_command(cmd: &mut Command) {
    cmd.env_clear();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        if let Some(system_root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", system_root);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
        #[cfg(target_os = "linux")]
        {
            // SAFETY: getpid runs before fork. The callback uses only system calls
            // with scalar arguments and no heap allocation before exec.
            unsafe {
                let parent = libc::getpid();
                cmd.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::getppid() != parent {
                        return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                    }
                    Ok(())
                });
            }
        }
    }
}
