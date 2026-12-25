use super::*;
use crate::network::Edit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::{
    Win32::{
        NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
        Networking::WinSock::{
            AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
        },
        System::{LibraryLoader::*, Registry::*},
    },
    core::GUID,
};

const MAX_DNS_REG_BYTES: usize = 64 * 1024;

/// Returns true for interface types that must never be targeted for system DNS
/// overrides: software loopback (`IF_TYPE_SOFTWARE_LOOPBACK`, 24) and OS tunnel
/// adapters such as Teredo/6to4/IP-HTTPS (`IF_TYPE_TUNNEL`, 131).
///
/// Note: third-party VPN adapters typically register as `IF_TYPE_PROP_VIRTUAL`
/// (53). If another VPN holds the lowest-metric default route, Windows routes
/// queries through it and users should disconnect conflicting VPNs before
/// enabling system DNS.
fn is_excluded_luid(luid_value: u64) -> bool {
    // NET_LUID_LH layout: bits 48..63 hold IfType.
    let if_type = (luid_value >> 48) as u32;
    matches!(if_type, IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_TUNNEL)
}

fn best_interface_index(ipv6: bool) -> Option<u32> {
    let mut index = 0u32;
    let status = if ipv6 {
        let mut addr = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 {
                    Byte: Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111).octets(),
                },
            },
            ..Default::default()
        };
        // SAFETY: SOCKADDR_IN6 is a valid IPv6 destination address and `index`
        // is a stack DWORD. GetBestInterfaceEx only queries the local route table.
        unsafe { GetBestInterfaceEx((&raw mut addr).cast(), &mut index) }
    } else {
        let mut addr = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes([1, 1, 1, 1]),
                },
            },
            ..Default::default()
        };
        // SAFETY: SOCKADDR_IN is a valid IPv4 destination address and `index`
        // is a stack DWORD. GetBestInterfaceEx only queries the local route table.
        unsafe { GetBestInterfaceEx((&raw mut addr).cast(), &mut index) }
    };
    if status != ERROR_SUCCESS || index == 0 {
        return None;
    }
    let mut luid = NET_LUID_LH::default();
    // SAFETY: `luid` is stack-allocated and read only on ERROR_SUCCESS.
    let ok = unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) == ERROR_SUCCESS };
    // SAFETY: `Value` is a plain u64 representation of the union.
    let excluded = ok && is_excluded_luid(unsafe { luid.Value });
    (!excluded).then_some(index)
}

pub fn default_interface() -> Option<u32> {
    best_interface_index(false).or_else(|| best_interface_index(true))
}

fn guid_to_bytes(guid: GUID) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[..4].copy_from_slice(&guid.data1.to_be_bytes());
    bytes[4..6].copy_from_slice(&guid.data2.to_be_bytes());
    bytes[6..8].copy_from_slice(&guid.data3.to_be_bytes());
    bytes[8..].copy_from_slice(&guid.data4);
    bytes
}

fn guid_from_bytes(bytes: [u8; 16]) -> GUID {
    GUID::from_u128(u128::from_be_bytes(bytes))
}

fn interface_guid(index: u32) -> Result<[u8; 16]> {
    let mut luid = NET_LUID_LH::default();
    let mut guid = GUID::from_u128(0);
    // SAFETY: Both output structs have the native types and are read only on success.
    unsafe {
        if ConvertInterfaceIndexToLuid(index, &mut luid) != ERROR_SUCCESS
            || is_excluded_luid(luid.Value)
            || ConvertInterfaceLuidToGuid(&luid, &mut guid) != ERROR_SUCCESS
        {
            return Err(FAIL);
        }
    }
    Ok(guid_to_bytes(guid))
}

fn plan_targets(v4: Option<[u8; 16]>, v6: Option<[u8; 16]>) -> Result<Vec<([u8; 16], bool)>> {
    let mut targets = Vec::new();
    if let Some(g4) = v4 {
        targets.push((g4, false));
        targets.push((g4, true));
    }
    if let Some(g6) = v6
        && !targets.contains(&(g6, true))
    {
        targets.push((g6, true));
    }
    if targets.is_empty() {
        return Err(FAIL);
    }
    Ok(targets)
}

type SetDns = unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;
fn setter() -> Option<SetDns> {
    // Compile-time ABI layout guard for Win64 indirect GUID passing (XCORE-14).
    const {
        assert!(size_of::<GUID>() == 16 && align_of::<GUID>() == 4);
    }
    // SAFETY: iphlpapi is a static import via GetBestInterfaceEx. Resolve the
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

fn registry_path(guid: [u8; 16], ipv6: bool) -> String {
    let service = if ipv6 { "Tcpip6" } else { "Tcpip" };
    let id = format!("{:032X}", u128::from_be_bytes(guid));
    format!(
        r"SYSTEM\CurrentControlSet\Services\{service}\Parameters\Interfaces\{{{}-{}-{}-{}-{}}}",
        &id[..8],
        &id[8..12],
        &id[12..16],
        &id[16..20],
        &id[20..]
    )
}

fn parse_nameservers(data: &str, ipv6: bool) -> Result<Vec<IpAddr>> {
    data.split([',', ';', ' ', '\t'])
        .filter(|v| !v.is_empty())
        .map(|s| {
            // Zone-scoped link-local IPv6 DNS (e.g. `fe80::1%12`) cannot be
            // round-tripped safely through `SetInterfaceDnsSettings` and is
            // explicitly fail-closed as `Error::Unsupported`.
            if ipv6 && s.contains('%') {
                return Err(Error::Unsupported);
            }
            let ip = s.parse::<IpAddr>().map_err(|_| Error::Unsupported)?;
            if ip.is_ipv6() != ipv6 {
                return Err(Error::Unsupported);
            }
            Ok(ip)
        })
        .collect()
}

fn parse_registry_nameservers(units: &[u16], multi_sz: bool, ipv6: bool) -> Result<Vec<IpAddr>> {
    if !multi_sz {
        let len = units.iter().position(|c| *c == 0).unwrap_or(units.len());
        let data = String::from_utf16(&units[..len]).map_err(|_| FAIL)?;
        return parse_nameservers(&data, ipv6);
    }
    let mut out = Vec::new();
    for segment in units.split(|c| *c == 0) {
        if segment.is_empty() {
            break;
        }
        let data = String::from_utf16(segment).map_err(|_| FAIL)?;
        out.extend(parse_nameservers(&data, ipv6)?);
    }
    Ok(out)
}

fn nameservers(guid: [u8; 16], ipv6: bool) -> Result<Vec<IpAddr>> {
    // Capture only the configured static list. Restoring DHCP's current lease
    // as static addresses would break roaming to another network.
    let path = wide(&registry_path(guid, ipv6))?;
    let mut buffer = vec![0u16; 4096];
    for _ in 0..3 {
        let mut bytes = (buffer.len() * size_of::<u16>()) as u32;
        let mut reg_type = 0u32;
        // SAFETY: Read REG_SZ or REG_MULTI_SZ into the bounded UTF-16 buffer.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                windows_sys::core::w!("NameServer"),
                RRF_RT_REG_SZ | RRF_RT_REG_MULTI_SZ,
                &mut reg_type,
                buffer.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND {
            return Ok(Vec::new());
        }
        if status == ERROR_MORE_DATA {
            let needed = bytes as usize;
            if needed == 0 || needed > MAX_DNS_REG_BYTES {
                return Err(Error::LimitExceeded);
            }
            buffer.resize(needed.div_ceil(size_of::<u16>()), 0);
            continue;
        }
        if status != ERROR_SUCCESS {
            return Err(FAIL);
        }
        let units = (bytes as usize / size_of::<u16>()).min(buffer.len());
        let multi_sz = match reg_type {
            REG_SZ => false,
            REG_MULTI_SZ => true,
            _ => return Err(FAIL),
        };
        return parse_registry_nameservers(&buffer[..units], multi_sz, ipv6);
    }
    Err(FAIL)
}

pub(super) fn read(guid: [u8; 16], ipv6: bool) -> Result<Setting> {
    Ok(Setting::Dns {
        guid,
        ipv6,
        servers: nameservers(guid, ipv6)?,
    })
}

pub(super) fn write(guid: [u8; 16], ipv6: bool, servers: &[IpAddr]) -> Result<()> {
    if servers.iter().any(|ip| ip.is_ipv6() != ipv6) {
        return Err(Error::InvalidInput);
    }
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
    let status = unsafe { set(guid_from_bytes(guid), &options) };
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
    let v4 = best_interface_index(false).and_then(|idx| interface_guid(idx).ok());
    let v6 = best_interface_index(true).and_then(|idx| interface_guid(idx).ok());
    plan_targets(v4, v6)?
        .into_iter()
        .map(|(guid, ipv6)| {
            let server = if ipv6 {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            } else {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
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
    fn guid_bytes_and_registry_key_roundtrip() {
        let orig = GUID::from_u128(0x12345678_9abc_def0_1122_334455667788);
        let bytes = guid_to_bytes(orig);
        let back = guid_from_bytes(bytes);
        assert_eq!(
            (orig.data1, orig.data2, orig.data3, orig.data4),
            (back.data1, back.data2, back.data3, back.data4)
        );
        assert_eq!(
            registry_path(bytes, false),
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{12345678-9ABC-DEF0-1122-334455667788}"
        );
        assert_eq!(
            registry_path(bytes, true),
            r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{12345678-9ABC-DEF0-1122-334455667788}"
        );
    }

    #[test]
    fn multi_interface_targets_and_loopback_filter() {
        let wifi = [1u8; 16];
        let eth = [2u8; 16];
        assert_eq!(
            plan_targets(Some(wifi), Some(wifi)).unwrap(),
            vec![(wifi, false), (wifi, true)]
        );
        assert_eq!(
            plan_targets(Some(eth), Some(wifi)).unwrap(),
            vec![(eth, false), (eth, true), (wifi, true)]
        );
        assert_eq!(plan_targets(None, Some(wifi)).unwrap(), vec![(wifi, true)]);
        assert_eq!(plan_targets(None, None), Err(FAIL));

        assert!(is_excluded_luid(u64::from(IF_TYPE_SOFTWARE_LOOPBACK) << 48));
        assert!(is_excluded_luid(u64::from(IF_TYPE_TUNNEL) << 48));
        assert!(!is_excluded_luid(6u64 << 48)); // IF_TYPE_ETHERNET_CSMACD
        assert!(!is_excluded_luid(71u64 << 48)); // IF_TYPE_IEEE80211
    }

    #[test]
    fn parses_reg_sz_and_reg_multi_sz_nameservers() {
        let sz: Vec<u16> = "1.1.1.1,8.8.8.8\0".encode_utf16().collect();
        assert_eq!(
            parse_registry_nameservers(&sz, false, false).unwrap(),
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            ]
        );
        let multi: Vec<u16> = "1.1.1.1\08.8.8.8\0\0".encode_utf16().collect();
        assert_eq!(
            parse_registry_nameservers(&multi, true, false).unwrap(),
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            ]
        );
        let empty_multi: Vec<u16> = "\0\0".encode_utf16().collect();
        assert!(
            parse_registry_nameservers(&empty_multi, true, false)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn parses_static_nameservers_and_rejects_mismatched_families() {
        assert!(parse_nameservers("", false).unwrap().is_empty());
        assert_eq!(
            parse_nameservers("1.1.1.1, 8.8.8.8;9.9.9.9\t4.2.2.1", false).unwrap(),
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
                IpAddr::V4(Ipv4Addr::new(4, 2, 2, 1)),
            ]
        );
        assert_eq!(
            parse_nameservers("2606:4700:4700::1111 2001:4860:4860::8888", true).unwrap(),
            vec![
                "2606:4700:4700::1111".parse::<IpAddr>().unwrap(),
                "2001:4860:4860::8888".parse::<IpAddr>().unwrap(),
            ]
        );
        assert_eq!(parse_nameservers("::1", false), Err(Error::Unsupported));
        assert_eq!(parse_nameservers("1.1.1.1", true), Err(Error::Unsupported));
        assert_eq!(
            parse_nameservers("fe80::1%12", true),
            Err(Error::Unsupported)
        );
        assert_eq!(
            parse_nameservers("not-an-ip", false),
            Err(Error::Unsupported)
        );
    }

    #[test]
    #[ignore = "reads default Windows adapter and static DNS settings"]
    fn read_only_dns_snapshot() {
        if dns_supported() && default_interface().is_some() {
            let plans = dns_plan().unwrap();
            assert!(!plans.is_empty());
            assert!(
                plans
                    .iter()
                    .all(|e| super::super::read(&e.before).unwrap() == e.before)
            );
        }
    }
}
