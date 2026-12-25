use super::*;
use crate::network::{Edit, Proxy};
use windows_sys::Win32::{
    NetworkManagement::Rras::{ERROR_BUFFER_TOO_SMALL, RASENTRYNAMEW, RasEnumEntriesW},
    Networking::WinInet::*,
};

fn names() -> Result<Vec<String>> {
    let entry = RASENTRYNAMEW {
        dwSize: size_of::<RASENTRYNAMEW>() as u32,
        ..Default::default()
    };
    let mut entries = vec![entry];
    let mut count = 0;
    for _ in 0..3 {
        let mut bytes = (entries.len() * size_of::<RASENTRYNAMEW>()) as u32;
        // SAFETY: The buffer length is in bytes, every entry has its correct dwSize.
        let status = unsafe {
            RasEnumEntriesW(null(), null(), entries.as_mut_ptr(), &mut bytes, &mut count)
        };
        if status == ERROR_BUFFER_TOO_SMALL {
            let n = (bytes as usize).div_ceil(size_of::<RASENTRYNAMEW>());
            if !(1..=250).contains(&n) {
                return Err(Error::LimitExceeded);
            }
            entries.resize(n, entry);
            continue;
        }
        if status != ERROR_SUCCESS || count as usize > entries.len() {
            return Err(FAIL);
        }
        let mut names = vec![String::new()];
        for e in &entries[..count as usize] {
            let buf = e.szEntryName;
            let len = buf.iter().position(|&c| c == 0).ok_or(FAIL)?;
            let name = String::from_utf16(&buf[..len]).map_err(|_| FAIL)?;
            if !names.contains(&name) {
                names.push(name);
            }
        }
        return Ok(names);
    }
    Err(FAIL)
}

type OptionValue = INTERNET_PER_CONN_OPTIONW;
type List = INTERNET_PER_CONN_OPTION_LISTW;
fn options() -> [OptionValue; 5] {
    [
        INTERNET_PER_CONN_FLAGS,
        INTERNET_PER_CONN_AUTODISCOVERY_FLAGS,
        INTERNET_PER_CONN_AUTOCONFIG_URL,
        INTERNET_PER_CONN_PROXY_BYPASS,
        INTERNET_PER_CONN_PROXY_SERVER,
    ]
    .map(|dw_option| OptionValue {
        dwOption: dw_option,
        ..Default::default()
    })
}
fn list(name: &mut [u16], opts: &mut [OptionValue; 5]) -> List {
    List {
        dwSize: size_of::<List>() as u32,
        pszConnection: if name.len() == 1 {
            null_mut()
        } else {
            name.as_mut_ptr()
        },
        dwOptionCount: 5,
        dwOptionError: 0,
        pOptions: opts.as_mut_ptr(),
    }
}

pub(super) fn read_proxy(connection: &str) -> Result<Proxy> {
    let mut name = wide(connection)?;
    let mut opts = options();
    let mut query = list(&mut name, &mut opts);
    let mut size = query.dwSize;
    // SAFETY: The list borrows name and opts through this synchronous query.
    // The final three options return NUL-terminated strings via GlobalAlloc.
    unsafe {
        let ok = InternetQueryOptionW(
            null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&raw mut query).cast(),
            &mut size,
        );
        let result = if ok != 0 && query.dwOptionError == 0 {
            (|| {
                Ok(Proxy {
                    connection: connection.into(),
                    flags: opts[0].Value.dwValue,
                    discovery: opts[1].Value.dwValue,
                    pac: from_wide(opts[2].Value.pszValue)?,
                    bypass: from_wide(opts[3].Value.pszValue)?,
                    server: from_wide(opts[4].Value.pszValue)?,
                })
            })()
        } else {
            Err(FAIL)
        };
        for opt in &opts[2..] {
            let p = opt.Value.pszValue;
            if !p.is_null() {
                GlobalFree(p.cast());
            }
        }
        result
    }
}

pub(super) fn write_proxy(p: &Proxy) -> Result<()> {
    let mut name = wide(&p.connection)?;
    let mut opts = options();
    opts[0].Value.dwValue = p.flags;
    opts[1].Value.dwValue = p.discovery;
    let mut strings = [wide(&p.pac)?, wide(&p.bypass)?, wide(&p.server)?];
    for (opt, value) in opts[2..].iter_mut().zip(&mut strings) {
        opt.Value.pszValue = value.as_mut_ptr();
    }
    let query = list(&mut name, &mut opts);
    // SAFETY: Each option uses the required variant. All string buffers outlive
    // the call. The null internet handle selects the current user's settings.
    let ok = unsafe {
        InternetSetOptionW(
            null(),
            INTERNET_OPTION_PER_CONNECTION_OPTION,
            (&raw const query).cast(),
            query.dwSize,
        )
    };
    if ok == 0 { Err(DENY) } else { Ok(()) }
}
pub(crate) fn notify_proxy() {
    // SAFETY: Both notification options take no input buffer.
    unsafe {
        InternetSetOptionW(null(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
        InternetSetOptionW(null(), INTERNET_OPTION_REFRESH, null(), 0);
    }
}

fn plan_edit(old: Proxy, server: &str, bypass: &str) -> Edit {
    let new = Proxy {
        flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
        server: server.into(),
        bypass: bypass.into(),
        ..old.clone()
    };
    Edit {
        before: Setting::Proxy(old),
        applied: Setting::Proxy(new),
    }
}

pub(crate) fn proxy_plan(port: u16, bypass: &[String]) -> Result<Vec<Edit>> {
    let server = format!("127.0.0.1:{port}");
    let bypass = bypass.join(";");
    names()?
        .into_iter()
        .map(|name| Ok(plan_edit(read_proxy(&name)?, &server, &bypass)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corporate_pac_autodetect_manual_and_empty_bypass_plan() {
        // Corporate PAC + AutoDetect: disabled in applied flags, preserved for restore.
        let corp = Proxy {
            connection: String::new(),
            flags: PROXY_TYPE_DIRECT | PROXY_TYPE_AUTO_PROXY_URL | PROXY_TYPE_AUTO_DETECT,
            discovery: AUTO_PROXY_FLAG_USER_SET,
            pac: "http://proxy.corp.internal/wpad.dat".into(),
            server: String::new(),
            bypass: String::new(),
        };
        let edit = plan_edit(corp.clone(), "127.0.0.1:2080", "localhost;<local>");
        assert!(edit.before == Setting::Proxy(corp.clone()));
        let Setting::Proxy(applied) = edit.applied else {
            panic!("expected proxy setting")
        };
        assert_eq!(applied.flags, PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY);
        assert_eq!(applied.flags & PROXY_TYPE_AUTO_PROXY_URL, 0);
        assert_eq!(applied.flags & PROXY_TYPE_AUTO_DETECT, 0);
        assert_eq!(applied.pac, corp.pac);
        assert_eq!(applied.discovery, corp.discovery);
        assert_eq!(applied.server, "127.0.0.1:2080");
        assert_eq!(applied.bypass, "localhost;<local>");

        // Existing manual proxy + empty bypass list.
        let manual = Proxy {
            connection: "CorpVPN".into(),
            flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
            discovery: 0,
            pac: String::new(),
            server: "10.0.0.1:8080".into(),
            bypass: "*.corp.local".into(),
        };
        let edit = plan_edit(manual.clone(), "127.0.0.1:2081", "");
        assert!(edit.before == Setting::Proxy(manual));
        let Setting::Proxy(applied) = edit.applied else {
            panic!("expected proxy setting")
        };
        assert_eq!(applied.connection, "CorpVPN");
        assert_eq!(applied.server, "127.0.0.1:2081");
        assert_eq!(applied.bypass, "");
    }

    #[test]
    #[ignore = "reads current-user WinINet settings without changing them"]
    fn read_only_wininet_snapshot() {
        let entries = proxy_plan(2080, &["localhost".into()]).unwrap();
        assert!(!entries.is_empty());
        for e in entries {
            assert!(read(&e.before).unwrap() == e.before);
        }
    }
}
