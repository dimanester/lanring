//! The IPv4 neighbor (ARP) table (SPEC.md §1.2, §2.4).
//!
//! [`neighbors`] snapshots `GetIpNetTable2(AF_INET)`. Every row is kept,
//! including the permanent multicast / broadcast entries Windows adds
//! (`224.0.0.22`, `239.255.255.250`, the subnet broadcast); their MAC is
//! `None`, so consumers that want hosts filter on `mac.is_some()`. Rows
//! without a link-layer address (Incomplete / Unreachable) are kept too:
//! the pipeline counts them to pace large scans.

use std::io;
use std::net::Ipv4Addr;

/// The state of a neighbor entry (`NL_NEIGHBOR_STATE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NeighborState {
    /// `NlnsUnreachable`: resolution failed; the host did not answer ARP.
    Unreachable,
    /// `NlnsIncomplete`: ARP requests sent, no answer yet.
    Incomplete,
    /// `NlnsProbe`: unicast ARP probes to confirm a cached entry.
    Probe,
    /// `NlnsDelay`: a cached entry was used; waiting before probing.
    Delay,
    /// `NlnsStale`: a cached MAC that has not been confirmed recently.
    Stale,
    /// `NlnsReachable`: confirmed recently (an ARP reply or upper-layer
    /// progress).
    Reachable,
    /// `NlnsPermanent`: a static or system entry.
    Permanent,
    /// Any other raw value.
    Other(i32),
}

impl NeighborState {
    /// The state of a raw `NL_NEIGHBOR_STATE` value.
    pub fn from_raw(v: i32) -> NeighborState {
        match v {
            0 => NeighborState::Unreachable,
            1 => NeighborState::Incomplete,
            2 => NeighborState::Probe,
            3 => NeighborState::Delay,
            4 => NeighborState::Stale,
            5 => NeighborState::Reachable,
            6 => NeighborState::Permanent,
            v => NeighborState::Other(v),
        }
    }

    /// The name `Get-NetNeighbor` prints for this state ("Reachable",
    /// "Stale", ...); `"Other"` for unknown values.
    pub fn name(self) -> &'static str {
        match self {
            NeighborState::Unreachable => "Unreachable",
            NeighborState::Incomplete => "Incomplete",
            NeighborState::Probe => "Probe",
            NeighborState::Delay => "Delay",
            NeighborState::Stale => "Stale",
            NeighborState::Reachable => "Reachable",
            NeighborState::Permanent => "Permanent",
            NeighborState::Other(_) => "Other",
        }
    }

    /// Whether the entry is still being resolved or failed to resolve
    /// (Incomplete or Unreachable): the entries that fill the 256-entry
    /// neighbor cache during a sweep (SPEC.md §2.5).
    pub fn is_unresolved(self) -> bool {
        matches!(self, NeighborState::Incomplete | NeighborState::Unreachable)
    }
}

/// One row of the IPv4 neighbor table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Neighbor {
    /// The neighbor's IPv4 address.
    pub ip: Ipv4Addr,
    /// Its MAC address; `None` when the row has no 6-byte link-layer address
    /// or the address is zero, broadcast or multicast.
    pub mac: Option<[u8; 6]>,
    /// The entry state.
    pub state: NeighborState,
    /// The interface index the entry belongs to.
    pub if_index: u32,
    /// The `IsRouter` flag (learned from router advertisements; rarely set
    /// for IPv4).
    pub is_router: bool,
    /// The `IsUnreachable` flag.
    pub is_unreachable: bool,
}

/// A snapshot of the IPv4 neighbor table, optionally of one interface.
pub fn neighbors(if_index: Option<u32>) -> io::Result<Vec<Neighbor>> {
    #[cfg(windows)]
    return imp::neighbors(if_index);
    #[cfg(not(windows))]
    {
        let _ = if_index;
        Err(unsupported())
    }
}

/// Resolves `dst` with `SendARP` (blocking: about 4.2 s for a host that does
/// not answer, see crates/win/README.md) and returns its MAC. `src` selects
/// the interface (`0.0.0.0` lets Windows choose). Also creates or refreshes
/// the neighbor entry. For measurements; the scan pipeline relies on ICMP to
/// trigger ARP instead.
pub fn send_arp(src: Ipv4Addr, dst: Ipv4Addr) -> io::Result<[u8; 6]> {
    #[cfg(windows)]
    return imp::send_arp(src, dst);
    #[cfg(not(windows))]
    {
        let _ = (src, dst);
        Err(unsupported())
    }
}

/// Flushes the entry for `ip` on interface `if_index` and resolves it again
/// with `ResolveIpNetEntry2` (blocking: ARP requests until the host answers
/// or resolution fails). Returns the refreshed row. Measurement-only (SPEC.md
/// §7 item 8, `probe_bench resolve`): the scan pipeline does not call it.
pub fn resolve_entry(if_index: u32, ip: Ipv4Addr) -> io::Result<Neighbor> {
    #[cfg(windows)]
    return imp::resolve_entry(if_index, ip);
    #[cfg(not(windows))]
    {
        let _ = (if_index, ip);
        Err(unsupported())
    }
}

/// The error the stubs return on non-Windows targets.
#[cfg(not(windows))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "lanring-win: only available on Windows",
    )
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::net::Ipv4Addr;

    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpNetTable2, MIB_IPNET_ROW2, MIB_IPNET_TABLE2, ResolveIpNetEntry2, SendARP,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    use super::{Neighbor, NeighborState};
    use crate::adapters::usable_mac;
    use crate::sys::win32_error;

    pub(super) fn neighbors(if_index: Option<u32>) -> io::Result<Vec<Neighbor>> {
        let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
        // SAFETY: valid out-pointer; the table is freed below.
        let rc = unsafe { GetIpNetTable2(AF_INET, &mut table) };
        if rc != NO_ERROR {
            // ERROR_NOT_FOUND (1168): an empty table.
            return if rc == 1168 {
                Ok(Vec::new())
            } else {
                Err(win32_error(rc))
            };
        }
        if table.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: GetIpNetTable2 succeeded: a header followed by NumEntries
        // rows.
        let n = unsafe { (*table).NumEntries } as usize;
        // SAFETY: as above; `addr_of!` avoids a reference to the 1-element
        // array that would not cover the trailing rows.
        let rows = unsafe { std::ptr::addr_of!((*table).Table).cast::<MIB_IPNET_ROW2>() };
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            // SAFETY: i < NumEntries, inside the allocation.
            let r = unsafe { &*rows.add(i) };
            if if_index.is_some_and(|ix| ix != r.InterfaceIndex) {
                continue;
            }
            // SAFETY: plain-data union; si_family is valid in every variant.
            if unsafe { r.Address.si_family } != AF_INET {
                continue;
            }
            // SAFETY: an AF_INET row; S_addr is in network byte order.
            let raw = unsafe { r.Address.Ipv4.sin_addr.S_un.S_addr };
            // SAFETY: plain-data union.
            let flags = unsafe { r.Anonymous.Flags };
            out.push(Neighbor {
                ip: Ipv4Addr::from(raw.to_ne_bytes()),
                mac: usable_mac(r.PhysicalAddressLength, &r.PhysicalAddress),
                state: NeighborState::from_raw(r.State),
                if_index: r.InterfaceIndex,
                is_router: flags & 0x01 != 0,
                is_unreachable: flags & 0x02 != 0,
            });
        }
        // SAFETY: the table came from GetIpNetTable2 and is freed once.
        unsafe { FreeMibTable(table.cast()) };
        Ok(out)
    }

    pub(super) fn resolve_entry(if_index: u32, ip: Ipv4Addr) -> io::Result<Neighbor> {
        let mut row = MIB_IPNET_ROW2 {
            InterfaceIndex: if_index,
            ..Default::default()
        };
        row.Address.si_family = AF_INET;
        row.Address.Ipv4.sin_family = AF_INET;
        row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        // SAFETY: `row` is a valid, initialized MIB_IPNET_ROW2 (interface
        // index and AF_INET address set) that the call may overwrite; a null
        // source address lets Windows pick the interface's own.
        let rc = unsafe { ResolveIpNetEntry2(&mut row, std::ptr::null()) };
        if rc != NO_ERROR {
            return Err(win32_error(rc));
        }
        // SAFETY: plain-data union.
        let flags = unsafe { row.Anonymous.Flags };
        Ok(Neighbor {
            ip,
            mac: usable_mac(row.PhysicalAddressLength, &row.PhysicalAddress),
            state: NeighborState::from_raw(row.State),
            if_index: row.InterfaceIndex,
            is_router: flags & 0x01 != 0,
            is_unreachable: flags & 0x02 != 0,
        })
    }

    pub(super) fn send_arp(src: Ipv4Addr, dst: Ipv4Addr) -> io::Result<[u8; 6]> {
        // Two u32: the 8-byte, 4-aligned buffer SendARP wants.
        let mut mac = [0u32; 2];
        let mut len = 6u32;
        // SAFETY: `mac` is writable for 8 bytes, `len` says 6.
        let rc = unsafe {
            SendARP(
                u32::from_ne_bytes(dst.octets()),
                u32::from_ne_bytes(src.octets()),
                mac.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != NO_ERROR {
            return Err(win32_error(rc));
        }
        let mut bytes = [0u8; 8];
        bytes[..4].copy_from_slice(&mac[0].to_ne_bytes());
        bytes[4..].copy_from_slice(&mac[1].to_ne_bytes());
        usable_mac(len, &bytes)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no usable MAC address"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_mapping_round_trip() {
        let all = [
            (0, NeighborState::Unreachable, "Unreachable"),
            (1, NeighborState::Incomplete, "Incomplete"),
            (2, NeighborState::Probe, "Probe"),
            (3, NeighborState::Delay, "Delay"),
            (4, NeighborState::Stale, "Stale"),
            (5, NeighborState::Reachable, "Reachable"),
            (6, NeighborState::Permanent, "Permanent"),
            (7, NeighborState::Other(7), "Other"),
            (-1, NeighborState::Other(-1), "Other"),
        ];
        for (raw, state, name) in all {
            assert_eq!(NeighborState::from_raw(raw), state);
            assert_eq!(state.name(), name);
        }
        assert!(NeighborState::Incomplete.is_unresolved());
        assert!(NeighborState::Unreachable.is_unresolved());
        assert!(!NeighborState::Stale.is_unresolved());
        assert!(!NeighborState::Reachable.is_unresolved());
    }

    #[cfg(not(windows))]
    #[test]
    fn stubs_off_windows() {
        assert_eq!(
            neighbors(None).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(
            send_arp(Ipv4Addr::UNSPECIFIED, ip).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            resolve_entry(1, ip).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}
