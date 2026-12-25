//! Collects PIDs holding active external TCP or UDP sockets via Win32 IP Helper tables.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_RCVD,
    MIB_TCP_STATE_SYN_SENT, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
    MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use crate::infra::win32::iphelper::query_iphelper_table;

const MAX_TABLE_BYTES: usize = 64 * 1024 * 1024;

pub(super) fn collect_active_socket_pids() -> HashSet<u32> {
    let mut pids = HashSet::new();
    collect_tcp4_pids(&mut pids);
    collect_tcp6_pids(&mut pids);
    collect_udp4_pids(&mut pids);
    collect_udp6_pids(&mut pids);
    pids
}

fn is_active_tcp_state(state: u32) -> bool {
    state == MIB_TCP_STATE_ESTAB.0 as u32
        || state == MIB_TCP_STATE_SYN_SENT.0 as u32
        || state == MIB_TCP_STATE_SYN_RCVD.0 as u32
        || state == MIB_TCP_STATE_CLOSE_WAIT.0 as u32
}

fn is_mapped_local(addr: Ipv6Addr) -> bool {
    addr.to_ipv4_mapped()
        .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
}

fn collect_tcp4_pids(out: &mut HashSet<u32>) {
    let Some(buf) = query_iphelper_table(MAX_TABLE_BYTES, |ptr, size| {
        // SAFETY: Valid 8-byte aligned buffer pointer (or `None` during size probe) and `size` out-param.
        unsafe { GetExtendedTcpTable(ptr, size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0) }
    }) else {
        return;
    };
    // SAFETY: Buffer was filled by `GetExtendedTcpTable(AF_INET, TCP_TABLE_OWNER_PID_ALL)`.
    let Some(rows): Option<&[MIB_TCPROW_OWNER_PID]> = (unsafe {
        buf.read_table_rows(
            std::mem::size_of::<u32>(),
            std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table),
        )
    }) else {
        return;
    };
    for row in rows {
        if !is_active_tcp_state(row.dwState) {
            continue;
        }
        let remote = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
        if !remote.is_loopback() && !remote.is_unspecified() {
            out.insert(row.dwOwningPid);
        }
    }
}

fn collect_tcp6_pids(out: &mut HashSet<u32>) {
    let Some(buf) = query_iphelper_table(MAX_TABLE_BYTES, |ptr, size| {
        // SAFETY: Valid 8-byte aligned buffer pointer (or `None` during size probe) and `size` out-param.
        unsafe { GetExtendedTcpTable(ptr, size, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0) }
    }) else {
        return;
    };
    // SAFETY: Buffer was filled by `GetExtendedTcpTable(AF_INET6, TCP_TABLE_OWNER_PID_ALL)`.
    let Some(rows): Option<&[MIB_TCP6ROW_OWNER_PID]> = (unsafe {
        buf.read_table_rows(
            std::mem::size_of::<u32>(),
            std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
        )
    }) else {
        return;
    };
    for row in rows {
        if !is_active_tcp_state(row.dwState) {
            continue;
        }
        let remote = Ipv6Addr::from(row.ucRemoteAddr);
        if !remote.is_loopback() && !remote.is_unspecified() && !is_mapped_local(remote) {
            out.insert(row.dwOwningPid);
        }
    }
}

fn collect_udp4_pids(out: &mut HashSet<u32>) {
    let Some(buf) = query_iphelper_table(MAX_TABLE_BYTES, |ptr, size| {
        // SAFETY: Valid 8-byte aligned buffer pointer (or `None` during size probe) and `size` out-param.
        unsafe { GetExtendedUdpTable(ptr, size, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0) }
    }) else {
        return;
    };
    // SAFETY: Buffer was filled by `GetExtendedUdpTable(AF_INET, UDP_TABLE_OWNER_PID)`.
    let Some(rows): Option<&[MIB_UDPROW_OWNER_PID]> = (unsafe {
        buf.read_table_rows(
            std::mem::size_of::<u32>(),
            std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table),
        )
    }) else {
        return;
    };
    for row in rows {
        if (row.dwLocalPort & 0xFFFF) == 0 {
            continue;
        }
        let local = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
        if !local.is_loopback() {
            out.insert(row.dwOwningPid);
        }
    }
}

fn collect_udp6_pids(out: &mut HashSet<u32>) {
    let Some(buf) = query_iphelper_table(MAX_TABLE_BYTES, |ptr, size| {
        // SAFETY: Valid 8-byte aligned buffer pointer (or `None` during size probe) and `size` out-param.
        unsafe { GetExtendedUdpTable(ptr, size, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0) }
    }) else {
        return;
    };
    // SAFETY: Buffer was filled by `GetExtendedUdpTable(AF_INET6, UDP_TABLE_OWNER_PID)`.
    let Some(rows): Option<&[MIB_UDP6ROW_OWNER_PID]> = (unsafe {
        buf.read_table_rows(
            std::mem::size_of::<u32>(),
            std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table),
        )
    }) else {
        return;
    };
    for row in rows {
        if (row.dwLocalPort & 0xFFFF) == 0 {
            continue;
        }
        let local = Ipv6Addr::from(row.ucLocalAddr);
        if !local.is_loopback() && !is_mapped_local(local) {
            out.insert(row.dwOwningPid);
        }
    }
}
