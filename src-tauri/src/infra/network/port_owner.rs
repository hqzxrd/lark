//! Looks up the PID and process name owning a local TCP or UDP port via IP Helper tables.

use lark_core::diagnostics::PortOwner;

/// Finds the owning process bound on local TCP (IPv4/IPv6 listener) or UDP (IPv4/IPv6) `<port>`.
pub fn find_tcp_port_owner(port: u16) -> Option<PortOwner> {
    #[cfg(windows)]
    {
        win_ports::find_tcp_port_owner(port)
    }
    #[cfg(not(windows))]
    {
        let _ = port;
        None
    }
}

#[cfg(windows)]
mod win_ports {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::path::Path;

    use windows::core::PWSTR;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use lark_core::diagnostics::PortOwner;

    use crate::infra::win32::handles::HandleGuard;
    use crate::infra::win32::iphelper::query_iphelper_table;

    const MAX_TABLE_BYTES: usize = 16 * 1024 * 1024;

    pub fn find_tcp_port_owner(port: u16) -> Option<PortOwner> {
        let pid = find_tcp4_listener_pid(port)
            .or_else(|| find_tcp6_listener_pid(port))
            .or_else(|| find_udp4_owner_pid(port))
            .or_else(|| find_udp6_owner_pid(port))?;
        let process_name = query_process_name_by_pid(pid).unwrap_or_else(|| format!("PID {pid}"));
        Some(PortOwner { process_name, pid })
    }

    fn is_local_bind_v6(addr: Ipv6Addr) -> bool {
        addr.is_loopback()
            || addr.is_unspecified()
            || addr
                .to_ipv4_mapped()
                .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
    }

    fn find_tcp4_listener_pid(port: u16) -> Option<u32> {
        let buf = query_iphelper_table(MAX_TABLE_BYTES, |ptr, size| {
            // SAFETY: `ptr` is either `None` (probe) or an 8-byte aligned writable buffer of `*size` bytes.
            unsafe { GetExtendedTcpTable(ptr, size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_LISTENER, 0) }
        })?;
        // SAFETY: Buffer was filled by `GetExtendedTcpTable(AF_INET, TCP_TABLE_OWNER_PID_LISTENER)`.
        let rows: &[MIB_TCPROW_OWNER_PID] = unsafe {
            buf.read_table_rows(
                std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>(),
                std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table),
            )?
        };
        rows.iter().find_map(|row| {
            let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            let addr = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            (local_port == port && (addr.is_loopback() || addr.is_unspecified())).then_some(row.dwOwningPid)
        })
    }

    fn find_tcp6_listener_pid(port: u16) -> Option<u32> {
        let buf = query_iphelper_table(MAX_TABLE_BYTES, |ptr, size| {
            // SAFETY: `ptr` is either `None` (probe) or an 8-byte aligned writable buffer of `*size` bytes.
            unsafe { GetExtendedTcpTable(ptr, size, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_LISTENER, 0) }
        })?;
        // SAFETY: Buffer was filled by `GetExtendedTcpTable(AF_INET6, TCP_TABLE_OWNER_PID_LISTENER)`.
        let rows: &[MIB_TCP6ROW_OWNER_PID] = unsafe {
            buf.read_table_rows(
                std::mem::size_of::<MIB_TCP6TABLE_OWNER_PID>(),
                std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
            )?
        };
        rows.iter().find_map(|row| {
            let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            (local_port == port && is_local_bind_v6(Ipv6Addr::from(row.ucLocalAddr))).then_some(row.dwOwningPid)
        })
    }

    fn find_udp4_owner_pid(port: u16) -> Option<u32> {
        let buf = query_iphelper_table(MAX_TABLE_BYTES, |ptr, size| {
            // SAFETY: `ptr` is either `None` (probe) or an 8-byte aligned writable buffer of `*size` bytes.
            unsafe { GetExtendedUdpTable(ptr, size, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0) }
        })?;
        // SAFETY: Buffer was filled by `GetExtendedUdpTable(AF_INET, UDP_TABLE_OWNER_PID)`.
        let rows: &[MIB_UDPROW_OWNER_PID] = unsafe {
            buf.read_table_rows(
                std::mem::size_of::<MIB_UDPTABLE_OWNER_PID>(),
                std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table),
            )?
        };
        rows.iter().find_map(|row| {
            let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            let addr = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            (local_port == port && (addr.is_loopback() || addr.is_unspecified())).then_some(row.dwOwningPid)
        })
    }

    fn find_udp6_owner_pid(port: u16) -> Option<u32> {
        let buf = query_iphelper_table(MAX_TABLE_BYTES, |ptr, size| {
            // SAFETY: `ptr` is either `None` (probe) or an 8-byte aligned writable buffer of `*size` bytes.
            unsafe { GetExtendedUdpTable(ptr, size, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0) }
        })?;
        // SAFETY: Buffer was filled by `GetExtendedUdpTable(AF_INET6, UDP_TABLE_OWNER_PID)`.
        let rows: &[MIB_UDP6ROW_OWNER_PID] = unsafe {
            buf.read_table_rows(
                std::mem::size_of::<MIB_UDP6TABLE_OWNER_PID>(),
                std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table),
            )?
        };
        rows.iter().find_map(|row| {
            let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            (local_port == port && is_local_bind_v6(Ipv6Addr::from(row.ucLocalAddr))).then_some(row.dwOwningPid)
        })
    }

    fn query_process_name_by_pid(pid: u32) -> Option<String> {
        // SAFETY: Read-only limited query open for PID.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let _guard = HandleGuard(handle);
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: Valid process handle and UTF-16 output buffer.
        unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_FORMAT(0), PWSTR(buf.as_mut_ptr()), &mut len).ok()?;
        }
        let path_str = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
        Path::new(&path_str)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .filter(|n| !n.is_empty())
    }
}
