//! Network adapters with their IPv4 networks (SPEC.md §1.2, §2.5).
//!
//! [`adapters`] reads `GetAdaptersAddresses(AF_INET, INCLUDE_GATEWAYS |
//! SKIP_ANYCAST | SKIP_MULTICAST)` and joins it by LUID with `GetIfTable2`
//! for the flags `GetAdaptersAddresses` does not report (hardware
//! interface, connector present, access type, physical medium). [`rank`]
//! orders them for the adapter picker and the automatic target; it is pure
//! and unit-tested on every platform.

use std::io;
use std::net::Ipv4Addr;

/// The physical medium of an adapter, as far as LanRing cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Medium {
    /// Wired Ethernet (`NdisPhysicalMedium802_3`, or `IF_TYPE_ETHERNET_CSMACD`
    /// when the physical medium is unspecified, as for virtual switches).
    Ethernet,
    /// Wi-Fi (`NdisPhysicalMediumNative802_11` / `WirelessLan`, or
    /// `IF_TYPE_IEEE80211`).
    Wifi,
    /// Anything else; holds the interface type (`IfType`, an IANA ifType
    /// such as 131 = tunnel, 23 = PPP, 24 = loopback, 53 = proprietary
    /// virtual).
    Other(u32),
}

/// One network adapter with its IPv4 configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adapter {
    /// The interface LUID (`NET_LUID.Value`): stable across reboots, the key
    /// for remembering the user's choice.
    pub luid: u64,
    /// The IPv4 interface index (`IfIndex`), as used by the neighbor table
    /// and `Get-NetIPInterface`.
    pub if_index: u32,
    /// The user-visible connection name ("Ethernet", "Wi-Fi").
    pub friendly_name: String,
    /// The driver description ("Intel(R) Ethernet Connection ...").
    pub description: String,
    /// The adapter's own MAC address; `None` when it has no 6-byte link
    /// address (tunnels, PPP, loopback) or it is all zero.
    pub mac: Option<[u8; 6]>,
    /// `OperStatus == IfOperStatusUp`.
    pub oper_up: bool,
    /// The IANA interface type (`IfType`): 6 Ethernet, 71 IEEE 802.11,
    /// 24 software loopback, 131 tunnel, 23 PPP, ...
    pub if_type: u32,
    /// The physical medium (see [`Medium`]).
    pub medium: Medium,
    /// A tunnel interface: `TunnelType != TUNNEL_TYPE_NONE` or
    /// `IfType == IF_TYPE_TUNNEL`.
    pub tunnel: bool,
    /// `InterfaceAndOperStatusFlags.HardwareInterface` from `GetIfTable2`: a
    /// real NIC rather than a filter, virtual switch or VPN adapter.
    pub hardware: bool,
    /// `InterfaceAndOperStatusFlags.ConnectorPresent` from `GetIfTable2`: a
    /// physical connector exists (false for virtual adapters).
    pub connector_present: bool,
    /// `AccessType == NET_IF_ACCESS_BROADCAST`: a broadcast medium with a
    /// neighbor table worth reading (false for point-to-point links).
    pub broadcast_access: bool,
    /// The IPv4 *interface* metric (`Ipv4Metric`, `Get-NetIPInterface
    /// InterfaceMetric`). The route metric of the default route is not
    /// added; Windows compares interface + route metric when it picks a
    /// route, which with the usual route metric 0 on every adapter gives the
    /// same order.
    pub metric: u32,
    /// The link MTU in bytes.
    pub mtu: u32,
    /// The transmit link speed in bits per second (0 if unknown).
    pub link_speed_bps: u64,
    /// The IPv4 unicast addresses with their on-link prefix length
    /// (`OnLinkPrefixLength`), in the order Windows lists them.
    pub ipv4: Vec<(Ipv4Addr, u8)>,
    /// The IPv4 default gateways.
    pub gateways: Vec<Ipv4Addr>,
    /// The IPv4 DNS servers configured on this adapter.
    pub dns: Vec<Ipv4Addr>,
    /// The connection-specific DNS suffix ("lan", "home"), empty if none.
    pub dns_suffix: String,
    /// The DHCPv4 server that gave the lease, if the address came from DHCP.
    pub dhcp_server: Option<Ipv4Addr>,
}

/// IANA ifType of a software loopback interface.
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
/// IANA ifType of PPP.
const IF_TYPE_PPP: u32 = 23;

/// MAC prefixes (OUIs) of virtual machine NICs: Hyper-V, VirtualBox,
/// VMware (three blocks), Parallels.
const VM_OUIS: [[u8; 3]; 6] = [
    [0x00, 0x15, 0x5D],
    [0x08, 0x00, 0x27],
    [0x00, 0x50, 0x56],
    [0x00, 0x0C, 0x29],
    [0x00, 0x05, 0x69],
    [0x00, 0x1C, 0x42],
];

/// Lower-case name fragments of virtual switch / host-only adapters.
const VM_NAMES: [&str; 6] = [
    "hyper-v",
    "vethernet",
    "virtualbox",
    "vmware",
    "wsl",
    "host-only",
];

impl Adapter {
    /// Whether `ip` is in one of this adapter's on-link IPv4 prefixes.
    pub fn is_on_link(&self, ip: Ipv4Addr) -> bool {
        self.ipv4.iter().any(|&(a, p)| same_prefix(a, ip, p))
    }

    /// Whether the adapter has an IPv4 address outside 169.254.0.0/16 and
    /// 127.0.0.0/8 (something worth scanning).
    pub fn has_routable_ipv4(&self) -> bool {
        self.ipv4
            .iter()
            .any(|(a, _)| !a.is_link_local() && !a.is_loopback() && !a.is_unspecified())
    }

    /// Whether this is the software loopback interface.
    pub fn is_loopback(&self) -> bool {
        self.if_type == IF_TYPE_SOFTWARE_LOOPBACK
            || (!self.ipv4.is_empty() && self.ipv4.iter().all(|(a, _)| a.is_loopback()))
    }

    /// Whether this is a host-side virtual switch or host-only adapter
    /// (Hyper-V / WSL vEthernet, VirtualBox, VMware): not a hardware
    /// interface and recognized by its name or its MAC prefix.
    pub fn is_vm_switch(&self) -> bool {
        if self.hardware {
            return false;
        }
        let name = format!("{} {}", self.friendly_name, self.description).to_lowercase();
        VM_NAMES.iter().any(|n| name.contains(n))
            || self
                .mac
                .is_some_and(|m| VM_OUIS.iter().any(|o| m.starts_with(o)))
    }

    /// Whether LanRing should treat the adapter as routed only (no neighbor
    /// table, no multicast): a tunnel, PPP or a non-broadcast link.
    pub fn is_routed_only(&self) -> bool {
        self.tunnel || self.if_type == IF_TYPE_PPP || !self.broadcast_access
    }
}

/// Whether `a` and `b` share the first `prefix` bits.
fn same_prefix(a: Ipv4Addr, b: Ipv4Addr, prefix: u8) -> bool {
    let mask = match prefix {
        0 => 0,
        p if p >= 32 => u32::MAX,
        p => u32::MAX << (32 - u32::from(p)),
    };
    u32::from(a) & mask == u32::from(b) & mask
}

/// Orders adapters for the picker and the automatic target (SPEC.md §2.5):
/// returns the indices of the usable adapters, best first.
///
/// Usable = operationally up, with at least one IPv4 address, not the
/// loopback interface. The order is lexicographic by:
///
/// 1. has an IPv4 address outside 169.254/16 (link-local-only last);
/// 2. not a gateway-less virtual switch (Hyper-V / WSL / VirtualBox /
///    VMware; a vEthernet external switch *with* a gateway stays in front);
/// 3. not a tunnel / PPP adapter;
/// 4. has a default gateway;
/// 5. lowest IPv4 interface metric;
/// 6. hardware interface first;
/// 7. lowest interface index (a stable tie-break).
pub fn rank(adapters: &[Adapter]) -> Vec<usize> {
    let mut idx: Vec<usize> = adapters
        .iter()
        .enumerate()
        .filter(|(_, a)| a.oper_up && !a.ipv4.is_empty() && !a.is_loopback())
        .map(|(i, _)| i)
        .collect();
    idx.sort_by_key(|&i| {
        let a = &adapters[i];
        let no_gw = a.gateways.is_empty();
        (
            !a.has_routable_ipv4(),
            no_gw && a.is_vm_switch(),
            a.tunnel || a.if_type == IF_TYPE_PPP,
            no_gw,
            a.metric,
            !a.hardware,
            a.if_index,
        )
    });
    idx
}

/// All IPv4-enabled network adapters (up or not), in the order
/// `GetAdaptersAddresses` returns them. See [`rank`] for choosing one.
pub fn adapters() -> io::Result<Vec<Adapter>> {
    #[cfg(windows)]
    return imp::adapters();
    #[cfg(not(windows))]
    Err(unsupported())
}

/// The computer's DNS host name (`GetComputerNameExW(ComputerNameDnsHostname)`:
/// the name in its original case, without the domain), or the NetBIOS name
/// if that is empty. The NetBIOS name (what NBSTAT returns) is the same name
/// upper-cased and cut to 15 characters. Empty on other targets or on
/// failure.
pub fn computer_name() -> String {
    #[cfg(windows)]
    return imp::computer_name();
    #[cfg(not(windows))]
    String::new()
}

/// The error the stubs return on non-Windows targets.
#[cfg(not(windows))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "lanring-win: only available on Windows",
    )
}

/// The medium from the physical medium type and the interface type.
#[cfg_attr(not(windows), allow(dead_code))]
fn medium_of(physical_medium: i32, if_type: u32) -> Medium {
    // NdisPhysicalMedium802_3 = 14, NdisPhysicalMediumNative802_11 = 9,
    // NdisPhysicalMediumWirelessLan = 1 (ntddndis.h).
    match physical_medium {
        14 => Medium::Ethernet,
        9 | 1 => Medium::Wifi,
        _ => match if_type {
            6 => Medium::Ethernet,
            71 => Medium::Wifi,
            t => Medium::Other(t),
        },
    }
}

/// A usable unicast MAC from a link-layer address: exactly 6 bytes, not all
/// zero, not broadcast, not multicast (I/G bit). Shared with `neighbors`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn usable_mac(len: u32, bytes: &[u8]) -> Option<[u8; 6]> {
    if len != 6 {
        return None;
    }
    let mac: [u8; 6] = bytes.get(..6)?.try_into().ok()?;
    if mac == [0; 6] || mac == [0xFF; 6] || mac[0] & 0x01 != 0 {
        return None;
    }
    Some(mac)
}

#[cfg(windows)]
mod imp {
    use std::collections::HashMap;
    use std::io;
    use std::net::Ipv4Addr;

    use windows_sys::Win32::Foundation::{
        ERROR_BUFFER_OVERFLOW, ERROR_MORE_DATA, ERROR_NO_DATA, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, GetIfTable2, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
        MIB_IF_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::{
        IfOperStatusUp, NET_IF_ACCESS_BROADCAST, TUNNEL_TYPE_NONE,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN, SOCKET_ADDRESS};
    use windows_sys::Win32::System::SystemInformation::{
        COMPUTER_NAME_FORMAT, ComputerNameDnsHostname, ComputerNameNetBIOS, GetComputerNameExW,
    };

    use super::{Adapter, medium_of, usable_mac};
    use crate::sys::{from_wide_ptr, win32_error};

    /// The flags `GetIfTable2` adds to an adapter.
    #[derive(Clone, Copy)]
    struct IfFlags {
        hardware: bool,
        connector_present: bool,
        broadcast_access: bool,
        physical_medium: i32,
        tunnel: bool,
    }

    /// Start size of the `GetAdaptersAddresses` buffer (Microsoft's advice:
    /// 15 KB avoids the second call in almost every case).
    const START_BUF: usize = 15 * 1024;

    pub(super) fn adapters() -> io::Result<Vec<Adapter>> {
        let flags = if_flags().unwrap_or_default();
        let gaa = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        // u64 elements: the structures need 8-byte alignment.
        let mut buf: Vec<u64> = vec![0; START_BUF / 8];
        let mut tries = 0;
        loop {
            let mut size = (buf.len() * 8) as u32;
            // SAFETY: `buf` is writable for `size` bytes and 8-aligned.
            let rc = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_INET),
                    gaa,
                    std::ptr::null(),
                    buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut size,
                )
            };
            match rc {
                NO_ERROR => break,
                ERROR_BUFFER_OVERFLOW if tries < 4 => {
                    tries += 1;
                    // The list can grow between calls: add some slack.
                    buf = vec![0; (size as usize).div_ceil(8) + 512];
                }
                // No IPv4 adapter at all.
                ERROR_NO_DATA => return Ok(Vec::new()),
                e => return Err(win32_error(e)),
            }
        }
        let mut out = Vec::new();
        let mut p = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !p.is_null() {
            // SAFETY: `p` is the head or a `Next` link of the list Windows
            // wrote into `buf`, which stays alive and unmodified here.
            let a = unsafe { &*p };
            // SAFETY: as above; the list stays valid while `buf` lives.
            out.push(unsafe { convert(a, &flags) });
            p = a.Next;
        }
        Ok(out)
    }

    /// One `IP_ADAPTER_ADDRESSES_LH` entry as an [`Adapter`].
    ///
    /// # Safety
    ///
    /// `a` comes from a successful `GetAdaptersAddresses` call whose buffer
    /// is still alive: all its pointers are null or valid.
    unsafe fn convert(a: &IP_ADAPTER_ADDRESSES_LH, flags: &HashMap<u64, IfFlags>) -> Adapter {
        // SAFETY: plain-data unions; every bit pattern is valid.
        let (luid, if_index) = unsafe { (a.Luid.Value, a.Anonymous1.Anonymous.IfIndex) };
        let f = flags.get(&luid).copied();
        let mut ipv4 = Vec::new();
        let mut u = a.FirstUnicastAddress;
        while !u.is_null() {
            // SAFETY: a list node of the caller's valid buffer.
            let n = unsafe { &*u };
            // SAFETY: the node's socket address belongs to the same buffer.
            if let Some(ip) = unsafe { sockaddr_v4(&n.Address) } {
                ipv4.push((ip, n.OnLinkPrefixLength));
            }
            u = n.Next;
        }
        let mut gateways = Vec::new();
        let mut g = a.FirstGatewayAddress;
        while !g.is_null() {
            // SAFETY: a list node of the caller's valid buffer.
            let n = unsafe { &*g };
            // SAFETY: as above.
            if let Some(ip) = unsafe { sockaddr_v4(&n.Address) } {
                gateways.push(ip);
            }
            g = n.Next;
        }
        let mut dns = Vec::new();
        let mut d = a.FirstDnsServerAddress;
        while !d.is_null() {
            // SAFETY: a list node of the caller's valid buffer.
            let n = unsafe { &*d };
            // SAFETY: as above.
            if let Some(ip) = unsafe { sockaddr_v4(&n.Address) } {
                dns.push(ip);
            }
            d = n.Next;
        }
        // SAFETY: as above; a zeroed SOCKET_ADDRESS (no DHCP) gives None.
        let dhcp_server = unsafe { sockaddr_v4(&a.Dhcpv4Server) }.filter(|ip| !ip.is_unspecified());
        let mac = usable_mac(a.PhysicalAddressLength, &a.PhysicalAddress);
        let physical_medium = f.map_or(0, |f| f.physical_medium);
        Adapter {
            luid,
            if_index,
            // SAFETY: null or NUL-terminated strings inside the buffer.
            friendly_name: unsafe { from_wide_ptr(a.FriendlyName) },
            // SAFETY: as above.
            description: unsafe { from_wide_ptr(a.Description) },
            mac,
            oper_up: a.OperStatus == IfOperStatusUp,
            if_type: a.IfType,
            medium: medium_of(physical_medium, a.IfType),
            tunnel: a.TunnelType != TUNNEL_TYPE_NONE
                || a.IfType == IF_TYPE_TUNNEL
                || f.is_some_and(|f| f.tunnel),
            hardware: f.is_some_and(|f| f.hardware),
            connector_present: f.is_some_and(|f| f.connector_present),
            // Without the GetIfTable2 row, assume a broadcast link (the
            // common case) rather than hiding the neighbor table.
            broadcast_access: f.is_none_or(|f| f.broadcast_access),
            metric: a.Ipv4Metric,
            mtu: a.Mtu,
            link_speed_bps: if a.TransmitLinkSpeed == u64::MAX {
                0
            } else {
                a.TransmitLinkSpeed
            },
            ipv4,
            gateways,
            dns,
            // SAFETY: null or a NUL-terminated string inside the buffer.
            dns_suffix: unsafe { from_wide_ptr(a.DnsSuffix) },
            dhcp_server,
        }
    }

    /// The IPv4 address of a `SOCKET_ADDRESS`, if it is one.
    ///
    /// # Safety
    ///
    /// `sa.lpSockaddr` is null or points to `sa.iSockaddrLength` readable
    /// bytes.
    unsafe fn sockaddr_v4(sa: &SOCKET_ADDRESS) -> Option<Ipv4Addr> {
        if sa.lpSockaddr.is_null() || (sa.iSockaddrLength as usize) < size_of::<SOCKADDR_IN>() {
            return None;
        }
        // SAFETY: at least size_of::<SOCKADDR_IN>() readable bytes (checked);
        // read_unaligned because the buffer gives no alignment promise.
        let sin = unsafe { std::ptr::read_unaligned(sa.lpSockaddr.cast::<SOCKADDR_IN>()) };
        if sin.sin_family != AF_INET {
            return None;
        }
        // SAFETY: plain-data union; S_addr is in network byte order.
        let raw = unsafe { sin.sin_addr.S_un.S_addr };
        Some(Ipv4Addr::from(raw.to_ne_bytes()))
    }

    /// `GetIfTable2` flags by LUID.
    fn if_flags() -> io::Result<HashMap<u64, IfFlags>> {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        // SAFETY: valid out-pointer; the table is freed below.
        let rc = unsafe { GetIfTable2(&mut table) };
        if rc != NO_ERROR {
            return Err(win32_error(rc));
        }
        if table.is_null() {
            return Ok(HashMap::new());
        }
        let mut map = HashMap::new();
        // SAFETY: GetIfTable2 succeeded: `table` points to a MIB_IF_TABLE2
        // header followed by NumEntries rows.
        let n = unsafe { (*table).NumEntries } as usize;
        // SAFETY: as above; `addr_of!` avoids a reference to the 1-element
        // array that would not cover the trailing rows.
        let rows = unsafe { std::ptr::addr_of!((*table).Table).cast::<MIB_IF_ROW2>() };
        for i in 0..n {
            // SAFETY: i < NumEntries, inside the allocation.
            let r = unsafe { &*rows.add(i) };
            let bits = r.InterfaceAndOperStatusFlags._bitfield;
            // SAFETY: plain-data union.
            let luid = unsafe { r.InterfaceLuid.Value };
            map.insert(
                luid,
                IfFlags {
                    hardware: bits & 0x01 != 0,
                    connector_present: bits & 0x04 != 0,
                    broadcast_access: r.AccessType == NET_IF_ACCESS_BROADCAST,
                    physical_medium: r.PhysicalMediumType,
                    tunnel: r.TunnelType != TUNNEL_TYPE_NONE,
                },
            );
        }
        // SAFETY: the table came from GetIfTable2 and is freed once.
        unsafe { FreeMibTable(table.cast()) };
        Ok(map)
    }

    pub(super) fn computer_name() -> String {
        let name = name_of(ComputerNameDnsHostname);
        if name.is_empty() {
            name_of(ComputerNameNetBIOS)
        } else {
            name
        }
    }

    fn name_of(format: COMPUTER_NAME_FORMAT) -> String {
        let mut buf = vec![0u16; 64];
        for _ in 0..3 {
            let mut len = buf.len() as u32;
            // SAFETY: `buf` is writable for `len` UTF-16 units.
            if unsafe { GetComputerNameExW(format, buf.as_mut_ptr(), &mut len) } != 0 {
                let len = (len as usize).min(buf.len());
                return String::from_utf16_lossy(buf.get(..len).unwrap_or_default());
            }
            if io::Error::last_os_error().raw_os_error() != Some(ERROR_MORE_DATA as i32) {
                break;
            }
            // `len` now holds the size needed, including the NUL.
            buf = vec![0u16; (len as usize).max(buf.len() * 2)];
        }
        String::new()
    }

    impl Default for IfFlags {
        fn default() -> Self {
            IfFlags {
                hardware: false,
                connector_present: false,
                broadcast_access: true,
                physical_medium: 0,
                tunnel: false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    /// A healthy wired adapter on 192.168.77.0/24; tweak fields per test.
    fn wired(if_index: u32) -> Adapter {
        Adapter {
            luid: 0x0006_0000_0100_0000 | u64::from(if_index),
            if_index,
            friendly_name: "Ethernet".into(),
            description: "Example Gigabit NIC".into(),
            mac: Some([0x02, 0, 0, 0, 0, if_index as u8]),
            oper_up: true,
            if_type: 6,
            medium: Medium::Ethernet,
            tunnel: false,
            hardware: true,
            connector_present: true,
            broadcast_access: true,
            metric: 25,
            mtu: 1500,
            link_speed_bps: 1_000_000_000,
            ipv4: vec![(ip("192.168.77.10"), 24)],
            gateways: vec![ip("192.168.77.1")],
            dns: vec![ip("192.168.77.1")],
            dns_suffix: "lan".into(),
            dhcp_server: Some(ip("192.168.77.1")),
        }
    }

    fn wsl_switch(if_index: u32) -> Adapter {
        Adapter {
            friendly_name: "vEthernet (WSL)".into(),
            description: "Hyper-V Virtual Ethernet Adapter".into(),
            mac: Some([0x00, 0x15, 0x5D, 0x01, 0x02, 0x03]),
            hardware: false,
            connector_present: false,
            metric: 5,
            ipv4: vec![(ip("198.51.100.1"), 20)],
            gateways: vec![],
            dns: vec![],
            dhcp_server: None,
            ..wired(if_index)
        }
    }

    fn vpn(if_index: u32) -> Adapter {
        Adapter {
            friendly_name: "Corp VPN".into(),
            description: "Example VPN Adapter".into(),
            mac: None,
            if_type: 53,
            medium: Medium::Other(53),
            hardware: false,
            connector_present: false,
            metric: 1,
            ipv4: vec![(ip("198.51.100.77"), 32)],
            gateways: vec![],
            ..wired(if_index)
        }
    }

    #[test]
    fn hardware_with_gateway_beats_lower_metric_virtual() {
        let list = vec![wsl_switch(52), vpn(7), wired(21)];
        let order = rank(&list);
        assert_eq!(order.first(), Some(&2), "wired adapter first: {order:?}");
        // The gateway-less WSL switch goes last, after the gateway-less VPN.
        assert_eq!(order, vec![2, 1, 0]);
    }

    #[test]
    fn down_loopback_and_empty_adapters_are_dropped() {
        let down = Adapter {
            oper_up: false,
            ..wired(3)
        };
        let lo = Adapter {
            friendly_name: "Loopback Pseudo-Interface 1".into(),
            if_type: 24,
            mac: None,
            ipv4: vec![(ip("127.0.0.1"), 8)],
            gateways: vec![],
            ..wired(1)
        };
        let no_ip = Adapter {
            ipv4: vec![],
            ..wired(4)
        };
        let ok = wired(9);
        let list = vec![down, lo, no_ip, ok];
        assert_eq!(rank(&list), vec![3]);
    }

    #[test]
    fn link_local_only_goes_last() {
        let ll = Adapter {
            friendly_name: "Wireless".into(),
            ipv4: vec![(ip("169.254.10.20"), 16)],
            gateways: vec![],
            metric: 1,
            ..wired(33)
        };
        let list = vec![ll, wsl_switch(52), wired(21)];
        assert_eq!(rank(&list), vec![2, 1, 0]);
    }

    #[test]
    fn lowest_metric_then_hardware_then_index() {
        let wifi = Adapter {
            medium: Medium::Wifi,
            if_type: 71,
            metric: 35,
            ..wired(12)
        };
        let eth = wired(21);
        // An external Hyper-V switch with a gateway stays among the real ones.
        let ext_switch = Adapter {
            gateways: vec![ip("192.168.77.1")],
            metric: 25,
            ..wsl_switch(30)
        };
        let eth2 = wired(14);
        let list = vec![wifi, eth, ext_switch, eth2];
        // metric 25: eth (hw, 21), eth2 (hw, 14), ext_switch (not hw) -> 14, 21, 30; then wifi.
        assert_eq!(rank(&list), vec![3, 1, 2, 0]);
    }

    #[test]
    fn tunnel_with_gateway_after_plain_adapters() {
        let tun = Adapter {
            tunnel: true,
            if_type: 131,
            metric: 1,
            hardware: false,
            ..wired(40)
        };
        let gwless = Adapter {
            gateways: vec![],
            ..wired(41)
        };
        let list = vec![tun, gwless, wired(42)];
        // Plain with gateway, then plain without one, then the tunnel.
        assert_eq!(rank(&list), vec![2, 1, 0]);
    }

    #[test]
    fn vm_switch_detection() {
        assert!(wsl_switch(1).is_vm_switch());
        assert!(!wired(1).is_vm_switch());
        assert!(!vpn(1).is_vm_switch());
        let vbox = Adapter {
            friendly_name: "Ethernet 3".into(),
            description: "Some Host Adapter".into(),
            mac: Some([0x08, 0x00, 0x27, 0xAA, 0xBB, 0xCC]),
            hardware: false,
            ..wired(5)
        };
        assert!(vbox.is_vm_switch());
        // A hardware NIC is never a VM switch, whatever its name.
        let named = Adapter {
            friendly_name: "vEthernet".into(),
            ..wired(6)
        };
        assert!(!named.is_vm_switch());
    }

    #[test]
    fn on_link_and_routed_only() {
        let a = wired(1);
        assert!(a.is_on_link(ip("192.168.77.200")));
        assert!(!a.is_on_link(ip("192.168.76.1")));
        assert!(!a.is_routed_only());
        let ppp = Adapter {
            if_type: 23,
            ..wired(3)
        };
        assert!(ppp.is_routed_only());
        let p2p = Adapter {
            broadcast_access: false,
            ..wired(4)
        };
        assert!(p2p.is_routed_only());
        assert!(same_prefix(ip("198.51.100.3"), ip("198.51.7.1"), 16));
        assert!(same_prefix(ip("198.51.100.3"), ip("192.0.2.1"), 0));
        assert!(!same_prefix(ip("198.51.100.3"), ip("198.51.100.4"), 32));
    }

    #[test]
    fn medium_mapping() {
        assert_eq!(medium_of(14, 6), Medium::Ethernet);
        assert_eq!(medium_of(9, 71), Medium::Wifi);
        assert_eq!(medium_of(1, 71), Medium::Wifi);
        assert_eq!(medium_of(0, 6), Medium::Ethernet);
        assert_eq!(medium_of(0, 71), Medium::Wifi);
        assert_eq!(medium_of(0, 131), Medium::Other(131));
    }

    #[test]
    fn usable_mac_rules() {
        let m = [0x02, 0, 0, 0, 0, 0x01, 0, 0];
        assert_eq!(usable_mac(6, &m), Some([0x02, 0, 0, 0, 0, 0x01]));
        assert_eq!(usable_mac(8, &m), None);
        assert_eq!(usable_mac(0, &m), None);
        assert_eq!(usable_mac(6, &[0; 6]), None);
        assert_eq!(usable_mac(6, &[0xFF; 6]), None);
        assert_eq!(usable_mac(6, &[0x01, 0x00, 0x5E, 0x7F, 0xFF, 0xFA]), None);
        assert_eq!(usable_mac(6, &[0x02, 0, 0]), None);
    }

    #[cfg(not(windows))]
    #[test]
    fn stubs_off_windows() {
        assert_eq!(adapters().unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(computer_name(), "");
    }
}
