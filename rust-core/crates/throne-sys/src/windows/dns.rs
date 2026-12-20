use super::*;
use crate::network::Edit;
use std::net::IpAddr;
use windows_sys::{
    Win32::{
        NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
        System::{LibraryLoader::*, Registry::*},
    },
    core::GUID,
};

pub fn default_interface() -> Option<u32> {
    let mut index = 0;
    // SAFETY: The destination is a network-order IPv4 address, the output is
    // one DWORD. This only queries the local route table.
    let status = unsafe { GetBestInterface(u32::from_ne_bytes([1, 1, 1, 1]), &mut index) };
    (status == ERROR_SUCCESS && index != 0).then_some(index)
}

fn interface() -> Result<[u8; 16]> {
    let index = default_interface().ok_or(FAIL)?;
    let mut luid = NET_LUID_LH::default();
    let mut guid = GUID::from_u128(0);
    // SAFETY: Both output structs have the native types and are read only on success.
    unsafe {
        if ConvertInterfaceIndexToLuid(index, &mut luid) != ERROR_SUCCESS
            || ConvertInterfaceLuidToGuid(&luid, &mut guid) != ERROR_SUCCESS
        {
            return Err(FAIL);
        }
    }
    let mut bytes = [0; 16];
    bytes[..4].copy_from_slice(&guid.data1.to_be_bytes());
    bytes[4..6].copy_from_slice(&guid.data2.to_be_bytes());
    bytes[6..8].copy_from_slice(&guid.data3.to_be_bytes());
    bytes[8..].copy_from_slice(&guid.data4);
    Ok(bytes)
}

type SetDns = unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;
fn setter() -> Option<SetDns> {
    // SAFETY: iphlpapi is a static import via GetBestInterface. Resolve the
    // newer export at runtime with the SDK's exact signature for older Windows.
    unsafe {
        let module = GetModuleHandleW(windows_sys::core::w!("iphlpapi.dll"));
        if module.is_null() {
            return None;
        }
        let f = GetProcAddress(module, c"SetInterfaceDnsSettings".as_ptr().cast())?;
        Some(std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            SetDns,
        >(f))
    }
}
pub fn dns_supported() -> bool {
    setter().is_some()
}

fn nameservers(guid: [u8; 16], ipv6: bool) -> Result<Vec<IpAddr>> {
    // Capture only the configured static list. Restoring DHCP's current lease
    // as static addresses would break roaming to another network.
    let service = if ipv6 { "Tcpip6" } else { "Tcpip" };
    let id = format!("{:032X}", u128::from_be_bytes(guid));
    let path = wide(&format!(
        r"SYSTEM\CurrentControlSet\Services\{service}\Parameters\Interfaces\{{{}-{}-{}-{}-{}}}",
        &id[..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..]
    ))?;
    let mut buffer = [0u16; 4096];
    let mut bytes = std::mem::size_of_val(&buffer) as u32;
    // SAFETY: Read REG_SZ into the bounded UTF-16 buffer with byte count.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            windows_sys::core::w!("NameServer"),
            RRF_RT_REG_SZ,
            null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(Vec::new());
    }
    if status != ERROR_SUCCESS {
        return Err(FAIL);
    }
    let len = buffer.iter().position(|c| *c == 0).ok_or(FAIL)?;
    let data = String::from_utf16(&buffer[..len]).map_err(|_| FAIL)?;
    data.split([',', ';', ' ', '\t'])
        .filter(|v| !v.is_empty())
        .map(|s| {
            let ip = s.parse::<IpAddr>().map_err(|_| Error::Unsupported)?;
            if ip.is_ipv6() != ipv6 {
                return Err(Error::Unsupported);
            }
            Ok(ip)
        })
        .collect()
}
pub(super) fn read(guid: [u8; 16], ipv6: bool) -> Result<Setting> {
    Ok(Setting::Dns {
        guid,
        ipv6,
        servers: nameservers(guid, ipv6)?,
    })
}

pub(super) fn write(guid: [u8; 16], ipv6: bool, servers: &[IpAddr]) -> Result<()> {
    let set = setter().ok_or(Error::Unsupported)?;
    let mut names = wide(
        &servers
            .iter()
            .map(IpAddr::to_string)
            .collect::<Vec<_>>()
            .join(","),
    )?;
    let flags = DNS_SETTING_NAMESERVER | if ipv6 { DNS_SETTING_IPV6 } else { 0 };
    let options = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: u64::from(flags),
        NameServer: names.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: NameServer points into the live UTF-16 buffer. Only the named
    // address family and NameServer flag are changed for the saved GUID.
    let status = unsafe { set(GUID::from_u128(u128::from_be_bytes(guid)), &options) };
    match status {
        ERROR_SUCCESS => Ok(()),
        ERROR_ACCESS_DENIED => Err(DENY),
        _ => Err(FAIL),
    }
}

pub(crate) fn dns_plan() -> Result<Vec<Edit>> {
    if !dns_supported() {
        return Err(Error::Unsupported);
    }
    let guid = interface()?;
    [false, true]
        .into_iter()
        .map(|ipv6| {
            let server = if ipv6 {
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            };
            Ok(Edit {
                before: read(guid, ipv6)?,
                applied: Setting::Dns {
                    guid,
                    ipv6,
                    servers: vec![server],
                },
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "reads default Windows adapter and static DNS settings"]
    fn read_only_dns_snapshot() {
        if dns_supported() && default_interface().is_some() {
            let plans = dns_plan().unwrap();
            assert_eq!(plans.len(), 2);
            assert!(
                plans
                    .iter()
                    .all(|e| super::super::read(&e.before).unwrap() == e.before)
            );
        }
    }
}
