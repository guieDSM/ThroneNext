use super::*;
use std::{ffi::c_void, fs::File};
use windows_sys::Win32::{
    Security::{Authorization::*, Cryptography::*},
    Storage::FileSystem::*,
};
use zeroize::{Zeroize, Zeroizing};

struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: All constructors below receive single-owner LocalAlloc buffers.
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn with_user<T>(f: impl FnOnce(PSID) -> Result<T>) -> Result<T> {
    let handle = token()?;
    let mut len = 0;
    // SAFETY: TokenUser writes into aligned storage of the queried byte count.
    // The SID is borrowed only by this private callback while its buffer lives.
    unsafe {
        GetTokenInformation(handle.as_raw_handle(), TokenUser, null_mut(), 0, &mut len);
        if (len as usize) < size_of::<TOKEN_USER>() || len > 4096 {
            return Err(DENY);
        }
        let mut storage = vec![0usize; (len as usize).div_ceil(size_of::<usize>())];
        let data = storage.as_mut_ptr().cast::<TOKEN_USER>();
        if GetTokenInformation(
            handle.as_raw_handle(),
            TokenUser,
            data.cast(),
            len,
            &mut len,
        ) == 0
        {
            return Err(DENY);
        }
        f((*data).User.Sid)
    }
}

pub(in crate::os) fn user_sid() -> Result<String> {
    with_user(|sid| {
        let mut raw = null_mut();
        // SAFETY: sid remains valid for the call. Hold the result until copied.
        unsafe {
            if ConvertSidToStringSidW(sid, &mut raw) == 0 {
                return Err(DENY);
            }
            let _allocated = Local(raw.cast());
            from_wide(raw)
        }
    })
}

pub(crate) fn create_private(path: &Path) -> Result<()> {
    let sid = user_sid()?;
    let descriptor = wide(&format!("O:{sid}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{sid})"))?;
    let path = path_wide(path)?;
    let mut raw = null_mut();
    // SAFETY: Initialize an owned, protected descriptor. Both the descriptor and
    // path outlive CreateDirectoryW. Existing paths are checked separately.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.as_ptr(),
            SDDL_REVISION_1,
            &mut raw,
            null_mut(),
        ) == 0
        {
            return Err(DENY);
        }
        let _allocated = Local(raw);
        let attr = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: raw,
            bInheritHandle: 0,
        };
        if CreateDirectoryW(path.as_ptr(), &attr) == 0 && GetLastError() != ERROR_ALREADY_EXISTS {
            return Err(DENY);
        }
    }
    Ok(())
}

/// # Safety
/// `owner` and `dacl` must be valid pointers returned by a Windows security
/// query (or null) and `user` must be a valid SID for the duration of the call.
unsafe fn verify_security(owner: PSID, dacl: *const ACL, user: PSID, dir: bool) -> Result<()> {
    // SAFETY: Caller guarantees `owner`, `dacl`, and `user` point into live OS
    // allocations for the duration of this check.
    unsafe {
        if owner.is_null()
            || dacl.is_null()
            || IsValidAcl(dacl) == 0
            || (EqualSid(owner, user) == 0
                && IsWellKnownSid(owner, WinBuiltinAdministratorsSid) == 0)
        {
            return Err(DENY);
        }
        let required_mask = if dir {
            FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY
        } else {
            FILE_GENERIC_READ | FILE_GENERIC_WRITE
        };
        let mut self_allowed = false;
        for i in 0..u32::from((*dacl).AceCount) {
            let mut p = null_mut();
            if GetAce(dacl, i, &mut p) == 0 || p.is_null() {
                return Err(DENY);
            }
            let header = p.cast::<ACE_HEADER>();
            // ACCESS_ALLOWED_ACE_TYPE = 0, SID header = 8 bytes.
            let offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
            let size = usize::from((*header).AceSize);
            if (*header).AceType != 0 || size < offset + 8 {
                return Err(DENY);
            }
            let mask = (*p.cast::<ACCESS_ALLOWED_ACE>()).Mask;
            let sid = p.cast::<u8>().add(offset);
            if size < offset + 8 + 4 * usize::from(*sid.add(1)) || IsValidSid(sid.cast()) == 0 {
                return Err(DENY);
            }
            if EqualSid(sid.cast(), user) != 0 {
                let effective = u32::from((*header).AceFlags) & INHERIT_ONLY_ACE == 0;
                let has_access = (mask & required_mask) == required_mask
                    || (mask & GENERIC_ALL) == GENERIC_ALL
                    || (mask & (GENERIC_READ | GENERIC_WRITE)) == (GENERIC_READ | GENERIC_WRITE);
                if effective && has_access {
                    self_allowed = true;
                }
            } else if IsWellKnownSid(sid.cast(), WinLocalSystemSid) == 0 {
                return Err(DENY);
            }
        }
        if !self_allowed {
            return Err(DENY);
        }
    }
    Ok(())
}

pub(crate) fn check_open_file(file: &File, _strict: bool) -> Result<()> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The output is the documented fixed-size handle information struct.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || info.nNumberOfLinks != 1
        || info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0
    {
        return Err(DENY);
    }
    with_user(|user| {
        let (mut owner, mut dacl, mut desc) = (null_mut(), null_mut(), null_mut());
        // SAFETY: Query security metadata directly on the already-opened handle
        // to avoid TOCTOU path replacement. Owner and DACL point inside `desc`.
        unsafe {
            if GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut desc,
            ) != ERROR_SUCCESS
            {
                return Err(DENY);
            }
            let _allocated = Local(desc);
            verify_security(owner, dacl, user, false)
        }
    })
}

pub(crate) fn check_private(path: &Path, dir: bool) -> Result<()> {
    let native = throne_model::host_path(path).map_err(|e| match e {
        Error::LimitExceeded => Error::LimitExceeded,
        _ => DENY,
    })?;
    if !dir {
        use std::os::windows::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&native)
            .map_err(|_| DENY)?;
        return check_open_file(&file, false);
    }
    let path = path_wide(path)?;
    // SAFETY: Open the directory directly with READ_CONTROL and
    // FILE_FLAG_OPEN_REPARSE_POINT to query security on the handle (no TOCTOU
    // and full extended-length path support).
    let handle = unsafe {
        let h = CreateFileW(
            path.as_ptr(),
            READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(DENY);
        }
        OwnedHandle::from_raw_handle(h)
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: Fixed-size output struct queried on our open directory handle.
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut info) } == 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(DENY);
    }
    with_user(|user| {
        let (mut owner, mut dacl, mut desc) = (null_mut(), null_mut(), null_mut());
        // SAFETY: Query security metadata on the open directory handle.
        unsafe {
            if GetSecurityInfo(
                handle.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut desc,
            ) != ERROR_SUCCESS
            {
                return Err(DENY);
            }
            let _allocated = Local(desc);
            verify_security(owner, dacl, user, true)
        }
    })
}

pub(crate) fn commit_file(temp: &Path, final_path: &Path, replace: bool) -> Result<()> {
    let (src, dst) = (path_wide(temp)?, path_wide(final_path)?);
    let flags = MOVEFILE_WRITE_THROUGH
        | if replace {
            MOVEFILE_REPLACE_EXISTING
        } else {
            0
        };
    // SAFETY: Both names are NUL-terminated paths inside the locked directory.
    if unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), flags) } == 0 {
        return Err(Error::Io);
    }
    Ok(())
}

fn dpapi(data: &[u8], encrypt: bool) -> Result<Zeroizing<Vec<u8>>> {
    let fail = Error::SecretProtection;
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len().try_into().map_err(|_| fail)?,
        pbData: data.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: DPAPI reads input only. The returned allocation is owned here
    // until it has been copied and cleared. No UI or machine-wide scope.
    unsafe {
        let ok = if encrypt {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 || output.pbData.is_null() {
            return Err(fail);
        }
        let _allocated = Local(output.pbData.cast());
        let bytes = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let copy = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        Ok(copy)
    }
}

pub(crate) fn protect(key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    dpapi(key, true)
}
pub(crate) fn unprotect(data: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let key = dpapi(data, false)?;
    if key.len() != 32 {
        return Err(Error::SecretProtection);
    }
    let mut result = Zeroizing::new([0; 32]);
    result.copy_from_slice(&key);
    Ok(result)
}
