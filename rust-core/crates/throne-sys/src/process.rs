use crate::os;
use std::process::{Child, Command};
use throne_model::Result;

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
