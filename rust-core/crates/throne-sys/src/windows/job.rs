use super::*;
use crate::process::Usage;
use std::{
    os::windows::process::CommandExt,
    process::{Child, Command},
};
use windows_sys::Win32::System::{Diagnostics::ToolHelp::*, JobObjects::*, ProcessStatus::*};

fn resume_primary_thread(pid: u32) -> Result<()> {
    // SAFETY: CreateToolhelp32Snapshot enumerates threads; the snapshot handle
    // is owned via OwnedHandle and closed on every exit path.
    let snapshot = unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if h == INVALID_HANDLE_VALUE {
            return Err(DENY);
        }
        OwnedHandle::from_raw_handle(h)
    };
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut resumed = false;
    // SAFETY: `entry.dwSize` is initialized to `size_of::<THREADENTRY32>()`.
    // Each opened thread handle is wrapped in OwnedHandle before ResumeThread.
    unsafe {
        if Thread32First(snapshot.as_raw_handle(), &mut entry) != 0 {
            loop {
                if entry.th32OwnerProcessID == pid {
                    let th = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                    if th.is_null() {
                        return Err(DENY);
                    }
                    let thread_handle = OwnedHandle::from_raw_handle(th);
                    if ResumeThread(thread_handle.as_raw_handle()) == u32::MAX {
                        return Err(DENY);
                    }
                    resumed = true;
                    break;
                }
                if Thread32Next(snapshot.as_raw_handle(), &mut entry) == 0 {
                    break;
                }
            }
        }
    }
    if resumed { Ok(()) } else { Err(DENY) }
}

pub(crate) struct Job(OwnedHandle);
impl Job {
    pub(crate) fn new(validation: bool) -> Result<Self> {
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if validation {
            limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            limits.ProcessMemoryLimit = 512 * 1024 * 1024;
        }
        // SAFETY: The new anonymous, non-inheritable handle has one owner and
        // the limits buffer matches the supplied information class.
        unsafe {
            let h = CreateJobObjectW(null(), null());
            if h.is_null() {
                return Err(DENY);
            }
            let job = OwnedHandle::from_raw_handle(h);
            if SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                return Err(DENY);
            }
            Ok(Self(job))
        }
    }
    pub(crate) fn spawn(&self, cmd: &mut Command) -> Result<Child> {
        // Start suspended so no child code runs before Job Object attachment.
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
        let mut child = cmd.spawn().map_err(|_| Error::EngineMissing)?;
        if let Err(e) = self
            .attach(&child)
            .and_then(|()| resume_primary_thread(child.id()))
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        Ok(child)
    }
    pub(crate) fn attach(&self, child: &Child) -> Result<()> {
        // SAFETY: Both handles are borrowed until the synchronous assignment returns.
        if unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), child.as_raw_handle()) } == 0 {
            Err(DENY)
        } else {
            Ok(())
        }
    }
}

pub(crate) fn usage() -> Option<Usage> {
    let size = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let mut mem = PROCESS_MEMORY_COUNTERS {
        cb: size,
        ..Default::default()
    };
    let mut start = FILETIME::default();
    let mut end = FILETIME::default();
    let mut user = FILETIME::default();
    let mut kernel = FILETIME::default();
    // SAFETY: A pseudo-handle to this process needs no close. All writable
    // outputs have the Windows API types specified by the two functions.
    unsafe {
        let h = GetCurrentProcess();
        if K32GetProcessMemoryInfo(h, &mut mem, size) == 0
            || GetProcessTimes(h, &mut start, &mut end, &mut kernel, &mut user) == 0
        {
            return None;
        }
    }
    let ticks = |v: FILETIME| u64::from(v.dwLowDateTime) | (u64::from(v.dwHighDateTime) << 32);
    Some(Usage {
        rss: mem.WorkingSetSize as u64,
        cpu_micros: (ticks(user) + ticks(kernel)) / 10,
    })
}
