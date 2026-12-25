use std::{collections::HashSet, net::SocketAddr};
use throne_model::{Error, Result};

/// Check the child listening on loopback before transmitting credentials.
/// A conflicting owner is different from a socket that isn't listening yet.
pub fn owns_listener(pid: u32, endpoint: SocketAddr, udp: bool) -> Result<bool> {
    owns_listeners(pid, &[(endpoint, udp)])
}

/// A single read of the OS listener table per family/transport. Large Xray
/// groups can have hundreds of bridge ports owned by the same child.
pub fn owns_listeners(pid: u32, endpoints: &[(SocketAddr, bool)]) -> Result<bool> {
    if pid == 0
        || endpoints.is_empty()
        || endpoints.len() > 4096
        || endpoints
            .iter()
            .any(|(e, _)| !e.ip().is_loopback() || e.port() == 0)
    {
        return Err(Error::InvalidInput);
    }
    for (v6, udp) in [(false, false), (true, false), (false, true), (true, true)] {
        let group: HashSet<_> = endpoints
            .iter()
            .filter_map(|(addr, datagram)| {
                (addr.is_ipv6() == v6 && *datagram == udp).then_some(*addr)
            })
            .collect();
        if !group.is_empty() && !platform_check(pid, &group, v6, udp)? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(windows)]
fn platform_check(pid: u32, targets: &HashSet<SocketAddr>, v6: bool, udp: bool) -> Result<bool> {
    use windows_sys::Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS},
        NetworkManagement::IpHelper::*,
        Networking::WinSock::{AF_INET, AF_INET6},
    };
    let family = u32::from(if !v6 { AF_INET } else { AF_INET6 });
    let mut storage = vec![0u32; 1024];
    for _ in 0..4 {
        let mut size = (storage.len() * size_of::<u32>()) as u32;
        // SAFETY: IP Helper accepts a DWORD-aligned output buffer and its
        // size in bytes. No table entry is dereferenced through a raw pointer.
        let status = unsafe {
            let dest = storage.as_mut_ptr().cast();
            if udp {
                GetExtendedUdpTable(dest, &mut size, 0, family, UDP_TABLE_OWNER_PID, 0)
            } else {
                GetExtendedTcpTable(dest, &mut size, 0, family, TCP_TABLE_OWNER_PID_LISTENER, 0)
            }
        };
        if status == ERROR_INSUFFICIENT_BUFFER && (4..=8 * 1024 * 1024).contains(&size) {
            storage.resize((size as usize).div_ceil(4), 0);
            continue;
        }
        if status != ERROR_SUCCESS {
            return Err(Error::Unavailable);
        }
        macro_rules! layout {
            ($table:ty,$row:ty,$address:ident) => {
                (
                    std::mem::offset_of!($table, table) / 4,
                    size_of::<$row>() / 4,
                    std::mem::offset_of!($row, $address) / 4,
                    std::mem::offset_of!($row, dwLocalPort) / 4,
                    std::mem::offset_of!($row, dwOwningPid) / 4,
                )
            };
        }
        let (offset, stride, addr, port, owner) = match (v6, udp) {
            (true, true) => layout!(MIB_UDP6TABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, ucLocalAddr),
            (true, false) => layout!(MIB_TCP6TABLE_OWNER_PID, MIB_TCP6ROW_OWNER_PID, ucLocalAddr),
            (false, true) => layout!(MIB_UDPTABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, dwLocalAddr),
            (false, false) => layout!(MIB_TCPTABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, dwLocalAddr),
        };
        let entries = storage[0] as usize;
        if entries > storage.len().saturating_sub(offset) / stride || offset > storage.len() {
            return Err(Error::Unavailable);
        }
        let mut found = HashSet::with_capacity(targets.len());
        for row in storage[offset..].chunks_exact(stride).take(entries) {
            let port = u16::from_be(row[port] as u16);
            let address = if v6 {
                let mut octets = [0u8; 16];
                for (chunk, word) in octets
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(&row[addr..addr + 4])
                {
                    chunk.copy_from_slice(&word.to_ne_bytes());
                }
                SocketAddr::from((octets, port))
            } else {
                SocketAddr::from((row[addr].to_ne_bytes(), port))
            };
            if targets.contains(&address) {
                if row[owner] != pid {
                    return Err(Error::Conflict);
                }
                found.insert(address);
            }
        }
        return Ok(found.len() == targets.len());
    }
    Err(Error::Unavailable)
}

#[cfg(target_os = "linux")]
fn platform_check(pid: u32, targets: &HashSet<SocketAddr>, v6: bool, udp: bool) -> Result<bool> {
    use std::{
        fs,
        io::{BufRead, BufReader},
    };
    let mut owned = HashSet::new();
    for entry in fs::read_dir(format!("/proc/{pid}/fd"))
        .map_err(|_| Error::Unavailable)?
        .take(16384)
        .flatten()
    {
        if let Ok(path) = fs::read_link(entry.path())
            && let Some(inode) = path
                .to_str()
                .and_then(|s| s.strip_prefix("socket:["))
                .and_then(|s| s.strip_suffix(']'))
        {
            owned.insert(inode.to_owned());
        }
    }
    let protocol = match (v6, udp) {
        (true, true) => "udp6",
        (true, false) => "tcp6",
        (false, true) => "udp",
        (false, false) => "tcp",
    };
    let mut remaining = targets
        .iter()
        .map(|endpoint| {
            let ip = match endpoint.ip() {
                std::net::IpAddr::V4(ip) => format!("{:08X}", u32::from_ne_bytes(ip.octets())),
                std::net::IpAddr::V6(ip) => ip
                    .octets()
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| format!("{:08X}", u32::from_ne_bytes(*c)))
                    .collect(),
            };
            format!("{ip}:{:04X}", endpoint.port())
        })
        .collect::<HashSet<_>>();
    let table =
        fs::File::open(format!("/proc/{pid}/net/{protocol}")).map_err(|_| Error::Unavailable)?;
    for line in BufReader::new(table).lines().skip(1).take(65536) {
        let line = line.map_err(|_| Error::Io)?;
        let mut fields = line.split_whitespace();
        if let Some(address) = fields.nth(1)
            && remaining.contains(address)
            && fields.nth(1) == Some(if udp { "07" } else { "0A" })
            && fields.nth(5).is_some_and(|n| owned.contains(n))
        {
            remaining.remove(address);
            if remaining.is_empty() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn platform_check(
    _pid: u32,
    _targets: &HashSet<SocketAddr>,
    _v6: bool,
    _udp: bool,
) -> Result<bool> {
    // A successful TCP connect alone cannot authenticate a process.
    Err(Error::Unsupported)
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests {
    use super::*;
    #[test]
    fn validates_tcp_and_udp_owners() {
        for host in ["127.0.0.1", "::1"] {
            let Ok(listener) = std::net::TcpListener::bind((host, 0)) else {
                continue;
            };
            let addr = listener.local_addr().unwrap();
            assert!(owns_listener(std::process::id(), addr, false).unwrap());
            assert!(!matches!(owns_listener(u32::MAX, addr, false), Ok(true)));
            let udp = std::net::UdpSocket::bind((host, 0)).unwrap();
            assert!(owns_listener(std::process::id(), udp.local_addr().unwrap(), true).unwrap());
            let other = std::net::TcpListener::bind((host, 0)).unwrap();
            let endpoints = [
                (addr, false),
                (other.local_addr().unwrap(), false),
                (udp.local_addr().unwrap(), true),
            ];
            assert!(owns_listeners(std::process::id(), &endpoints).unwrap());
            drop(other);
            assert!(!owns_listeners(std::process::id(), &endpoints).unwrap());
        }
        assert!(owns_listener(2, "192.0.2.2:80".parse().unwrap(), false).is_err());
    }
}
