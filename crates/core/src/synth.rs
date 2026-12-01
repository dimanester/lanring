//! The deterministic demo network (SPEC.md §1.1).
//!
//! [`demo_network`] invents a plausible home network on 192.168.77.0/24
//! (or, `wide`, on 192.168.76.0/22 with about 120 hosts): a router at .1,
//! this PC, a few Windows PCs and a MacBook, phones and a tablet with
//! locally administered (private Wi-Fi) MACs, a printer, a TV, an Apple TV,
//! a speaker, a NAS, smart plugs, two Raspberry Pis, a camera, consoles, a
//! Wi-Fi repeater whose MAC is shared by a device behind it, a few silent
//! unknowns and one stale neighbor entry. Nothing in it is real: MACs are
//! well-known vendor OUI prefixes (or `x2:` locally administered) plus
//! random NIC bytes, and names, titles and dates are made up. The same seed
//! always gives the same network.
//!
//! Each host comes twice: as [`HostProfile`], which tells the simulator
//! (M2) which probes it answers and how fast, and as the [`Host`] a full
//! scan would produce from those answers (built through the real merge
//! functions and [`classify`]). [`demo_known_store`] gives a matching
//! in-memory known store (an earlier baseline with custom names, a few
//! new devices and two offline ones). Times are relative to [`DEMO_NOW`].
//!
//! [`Rng`] is RingScan's tiny SplitMix64 generator, so tests need no extra
//! crates.

use std::net::Ipv4Addr;

use crate::classify::classify;
use crate::host::{
    DeviceKind, Host, HttpInfo, MacSource, NameSource, PortState, UpnpInfo, mark_shared_macs,
};
use crate::known::{
    DeviceKey, KnownDevice, KnownNetwork, KnownStore, NetworkIdentity, STORE_VERSION,
};
use crate::ports::DEFAULT_PORTS;
use crate::{Ipv4Net, Mac};

/// The demo's "now": 2026-11-28T12:00:00Z (unix seconds).
pub const DEMO_NOW: i64 = 1_795_867_200;

const DAY: i64 = 86_400;

/// SplitMix64 pseudo-random generator (deterministic, not cryptographic).
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    /// A generator for a seed.
    pub fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x2545_f491_4f6c_dd1d)
    }

    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (0 if `n == 0`).
    pub fn below(&mut self, n: u64) -> u64 {
        ((u128::from(self.next_u64()) * u128::from(n)) >> 64) as u64
    }

    /// Uniform in `[0, 1)`.
    pub fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// True with probability `p`.
    pub fn chance(&mut self, p: f64) -> bool {
        self.unit() < p
    }

    /// Uniform in `[lo, hi)` as `f32`.
    pub fn range_f32(&mut self, lo: f32, hi: f32) -> f32 {
        lo + (hi - lo) * self.unit() as f32
    }

    /// A uniformly chosen element, `None` for an empty slice.
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        items.get(self.below(items.len() as u64) as usize)
    }
}

/// Real, well-known OUI prefixes used for synthetic MACs, with the short
/// vendor names the demo shows.
pub const DEMO_OUIS: [([u8; 3], &str); 15] = [
    ([0xB8, 0x27, 0xEB], "Raspberry Pi Foundation"),
    ([0xDC, 0xA6, 0x32], "Raspberry Pi Trading"),
    ([0x50, 0xC7, 0xBF], "TP-Link"),
    ([0x00, 0x11, 0x32], "Synology"),
    ([0x00, 0x0E, 0x58], "Sonos"),
    ([0x00, 0x09, 0xBF], "Nintendo"),
    ([0x00, 0x04, 0x1F], "Sony Interactive Entertainment"),
    ([0x00, 0x03, 0x93], "Apple"),
    ([0x00, 0x1B, 0x21], "Intel Corporate"),
    ([0x00, 0x14, 0x22], "Dell"),
    ([0x24, 0x0A, 0xC4], "Espressif"),
    ([0x3C, 0xD9, 0x2B], "Hewlett Packard"),
    ([0x00, 0x1B, 0xA9], "Brother Industries"),
    ([0xF4, 0xF5, 0xD8], "Google"),
    ([0x44, 0x19, 0xB6], "Hikvision"),
];

/// The demo vendor of a MAC (from [`DEMO_OUIS`]; `None` for locally
/// administered and unlisted prefixes).
pub fn demo_vendor(mac: Mac) -> Option<&'static str> {
    let b = mac.bytes();
    DEMO_OUIS
        .iter()
        .find(|(p, _)| p[..] == b[..3])
        .map(|(_, v)| *v)
}

/// The demo adapter (what the network card in the left panel shows).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DemoAdapter {
    /// Adapter name.
    pub name: String,
    /// This PC's computer name.
    pub computer_name: String,
    /// This PC's address.
    pub ip: Ipv4Addr,
    /// Prefix length (24, or 22 for `wide`).
    pub prefix: u8,
    /// This PC's MAC.
    pub mac: Mac,
    /// Default gateway.
    pub gateway_ip: Ipv4Addr,
    /// The gateway's MAC.
    pub gateway_mac: Mac,
    /// DNS servers.
    pub dns: Vec<Ipv4Addr>,
    /// DNS suffix.
    pub dns_suffix: String,
}

impl DemoAdapter {
    /// The on-link subnet.
    pub fn subnet(&self) -> Ipv4Net {
        Ipv4Net::new(self.ip, self.prefix)
    }

    /// The known-store identity of the demo network.
    pub fn identity(&self) -> NetworkIdentity {
        NetworkIdentity {
            subnet: self.subnet(),
            gateway_ip: Some(self.gateway_ip),
            gateway_mac: Some(self.gateway_mac),
            dns_suffix: Some(self.dns_suffix.clone()),
        }
    }
}

/// How a host appears in the neighbor table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NeighborEntry {
    /// Not listed (this PC itself).
    Absent,
    /// Resolved by ARP during the sweep.
    Reachable,
    /// A cached entry of a device that is gone (never confirmed).
    Stale,
}

/// An NBSTAT reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NbstatAnswer {
    /// Unique name (suffix 0x00).
    pub name: String,
    /// Workgroup.
    pub group: Option<String>,
    /// UNIT_ID (often zero).
    pub unit_id: Mac,
}

/// An SSDP responder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsdpAnswer {
    /// TCP port of the description (`LOCATION: http://<ip>:<port><path>`).
    pub port: u16,
    /// Path of the description.
    pub path: String,
    /// `SERVER:` header.
    pub server: String,
    /// The description's fields.
    pub upnp: UpnpInfo,
}

/// What one demo host answers, for the simulator.
#[derive(Clone, Debug, PartialEq)]
pub struct HostProfile {
    /// Address.
    pub ip: Ipv4Addr,
    /// MAC in the neighbor table.
    pub mac: Mac,
    /// Demo vendor of `mac`.
    pub vendor: Option<&'static str>,
    /// This PC.
    pub is_self: bool,
    /// The gateway.
    pub is_gateway: bool,
    /// Neighbor-table presence.
    pub neighbor: NeighborEntry,
    /// When the ARP resolution completes after the first packet (ms).
    pub arp_delay_ms: f32,
    /// Answers ICMP echo.
    pub icmp: bool,
    /// ICMP round trip (ms).
    pub rtt_ms: f32,
    /// TTL of its replies.
    pub ttl: u8,
    /// NBSTAT reply.
    pub nbstat: Option<NbstatAnswer>,
    /// mDNS reverse-lookup answer (`name.local`).
    pub mdns_name: Option<String>,
    /// mDNS service types it advertises.
    pub mdns_services: Vec<String>,
    /// PTR answer from the router's DNS.
    pub ptr_name: Option<String>,
    /// SSDP responder.
    pub ssdp: Option<SsdpAnswer>,
    /// Delay of UDP replies (ms).
    pub udp_delay_ms: f32,
    /// Open TCP ports, ascending.
    pub open_ports: Vec<u16>,
    /// Unlisted ports answer RST (Closed) instead of nothing (Filtered).
    pub rst_closed: bool,
    /// TCP connect time (ms).
    pub tcp_rtt_ms: f32,
    /// HTTP heads per open web port.
    pub http: Vec<HttpInfo>,
    /// When the device was first seen (unix seconds; within the last two
    /// days = new in [`demo_known_store`]).
    pub first_seen: i64,
}

impl HostProfile {
    /// The connect result for a port.
    pub fn port_state(&self, port: u16) -> PortState {
        if self.neighbor == NeighborEntry::Stale {
            PortState::Unreachable
        } else if self.open_ports.binary_search(&port).is_ok() {
            PortState::Open
        } else if self.rst_closed {
            PortState::Closed
        } else {
            PortState::Filtered
        }
    }

    /// Whether the device is really there (a stale entry is not).
    pub fn present(&self) -> bool {
        self.neighbor != NeighborEntry::Stale
    }

    /// The host a full scan with `ports` and names on would produce.
    pub fn to_host(&self, ports: &[u16]) -> Host {
        let mut h = Host::new(self.ip);
        match self.neighbor {
            NeighborEntry::Absent => {}
            NeighborEntry::Reachable => h.merge_neighbor(Some(self.mac), true),
            NeighborEntry::Stale => h.merge_neighbor(Some(self.mac), false),
        }
        if self.is_self {
            h.mark_self();
            h.set_mac(self.mac, MacSource::Arp);
        }
        if self.is_gateway {
            h.mark_gateway();
        }
        if !self.present() {
            h.kind = classify(&h, self.vendor);
            return h;
        }
        if self.icmp {
            h.merge_echo(self.rtt_ms, Some(self.ttl));
        }
        if let Some(nb) = &self.nbstat {
            h.merge_udp_alive();
            h.merge_name(NameSource::Nbns, &nb.name);
            if let Some(g) = &nb.group {
                h.merge_name(NameSource::NbnsGroup, g);
            }
            h.set_mac(nb.unit_id, MacSource::Nbstat);
        }
        if let Some(n) = &self.mdns_name {
            h.merge_udp_alive();
            h.merge_name(NameSource::Mdns, n);
        }
        if !self.mdns_services.is_empty() {
            h.merge_udp_alive();
            h.merge_mdns_services(&self.mdns_services);
        }
        if let Some(n) = &self.ptr_name {
            h.merge_name(NameSource::Dns, n);
        }
        if let Some(s) = &self.ssdp {
            h.merge_udp_alive();
            h.merge_upnp(&s.upnp);
        }
        for &p in ports {
            let st = self.port_state(p);
            h.merge_port(p, st, st.proves_alive().then_some(self.tcp_rtt_ms));
        }
        for x in &self.http {
            if ports.contains(&x.port) {
                h.merge_http(x.clone());
            }
        }
        h.kind = classify(&h, self.vendor);
        h
    }
}

/// The demo network: adapter, simulator profiles and the scan result.
#[derive(Clone, Debug, PartialEq)]
pub struct DemoNetwork {
    /// The adapter.
    pub adapter: DemoAdapter,
    /// What each host answers, ascending by IP.
    pub profiles: Vec<HostProfile>,
    /// The scan result for each profile (same order), with the default
    /// ports; shared MACs marked.
    pub hosts: Vec<Host>,
}

/// The roles a demo host can have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Router,
    SelfPc,
    WindowsPc,
    MacBook,
    IPhone,
    Android,
    IPad,
    Printer,
    Tv,
    AppleTv,
    Speaker,
    Nas,
    Plug,
    HomeKitBridge,
    PiDesktop,
    PiServer,
    Camera,
    Switch,
    PlayStation,
    Repeater,
    Silent,
    Stale,
}

/// The 38 hosts of the /24.
const BASE_ROLES: [Role; 38] = [
    Role::Router,
    Role::SelfPc,
    Role::WindowsPc,
    Role::WindowsPc,
    Role::WindowsPc,
    Role::MacBook,
    Role::IPhone,
    Role::IPhone,
    Role::IPhone,
    Role::Android,
    Role::Android,
    Role::Android,
    Role::IPad,
    Role::Printer,
    Role::Tv,
    Role::AppleTv,
    Role::Speaker,
    Role::Nas,
    Role::Plug,
    Role::Plug,
    Role::Plug,
    Role::Plug,
    Role::Plug,
    Role::Plug,
    Role::Plug,
    Role::HomeKitBridge,
    Role::PiDesktop,
    Role::PiServer,
    Role::Camera,
    Role::Switch,
    Role::PlayStation,
    Role::Repeater,
    Role::Silent,
    Role::Silent,
    Role::Silent,
    Role::Silent,
    Role::Stale,
    Role::Camera,
];

/// Extra roles for `wide`, picked at random.
const WIDE_ROLES: [Role; 10] = [
    Role::IPhone,
    Role::Android,
    Role::Android,
    Role::Plug,
    Role::Plug,
    Role::WindowsPc,
    Role::Silent,
    Role::Camera,
    Role::Printer,
    Role::PiServer,
];

fn oui(vendor: &str) -> [u8; 3] {
    DEMO_OUIS
        .iter()
        .find(|(_, v)| *v == vendor)
        .map_or([0x02, 0, 0], |(p, _)| *p)
}

/// A MAC with a vendor prefix and random NIC bytes.
fn vendor_mac(rng: &mut Rng, vendor: &str) -> Mac {
    let p = oui(vendor);
    let r = rng.next_u64().to_le_bytes();
    Mac([p[0], p[1], p[2], r[0], r[1], r[2]])
}

/// A random locally administered unicast MAC (private Wi-Fi address).
fn private_mac(rng: &mut Rng) -> Mac {
    let r = rng.next_u64().to_le_bytes();
    Mac([(r[0] & 0xFC) | 0x02, r[1], r[2], r[3], r[4], r[5]])
}

fn http(port: u16, title: &str, server: &str) -> HttpInfo {
    HttpInfo {
        port,
        tls: port == 443 || port == 8443,
        status: 200,
        title: Some(title.to_string()),
        server: Some(server.to_string()),
    }
}

fn upnp(device: &str, name: &str, maker: &str, model: &str) -> UpnpInfo {
    UpnpInfo {
        friendly_name: Some(name.to_string()),
        manufacturer: Some(maker.to_string()),
        model_name: Some(model.to_string()),
        model_number: Some("1".to_string()),
        device_type: Some(format!("urn:schemas-upnp-org:device:{device}:1")),
    }
}

fn ssdp(port: u16, path: &str, info: UpnpInfo) -> SsdpAnswer {
    SsdpAnswer {
        port,
        path: path.to_string(),
        server: "Linux/5.10 UPnP/1.0 demo/1.0".to_string(),
        upnp: info,
    }
}

/// Per-role counters for numbered names.
#[derive(Default)]
struct Counters {
    pc: u32,
    iphone: u32,
    android: u32,
    plug: u32,
    camera: u32,
    printer: u32,
    pi: u32,
    silent: u32,
}

fn numbered(base: &str, n: u32) -> String {
    if n <= 1 {
        base.to_string()
    } else {
        format!("{base}-{n}")
    }
}

const PC_NAMES: [&str; 6] = [
    "OFFICE-PC",
    "LAPTOP-K7M2",
    "GAMING-PC",
    "DESKTOP-4QF9",
    "STUDY-PC",
    "LAPTOP-9XA1",
];

/// Builds one profile (IP, MAC, answers, timing) for a role.
fn profile(rng: &mut Rng, role: Role, ip: Ipv4Addr, n: &mut Counters, suffix: &str) -> HostProfile {
    let wired = rng.range_f32(0.2, 1.8);
    let wifi = rng.range_f32(2.0, 35.0);
    let iot = rng.range_f32(4.0, 110.0);
    let old = DEMO_NOW - (30 + rng.below(330) as i64) * DAY;
    let mut p = HostProfile {
        ip,
        mac: private_mac(rng),
        vendor: None,
        is_self: false,
        is_gateway: false,
        neighbor: NeighborEntry::Reachable,
        arp_delay_ms: 0.0,
        icmp: true,
        rtt_ms: wifi,
        ttl: 64,
        nbstat: None,
        mdns_name: None,
        mdns_services: Vec::new(),
        ptr_name: None,
        ssdp: None,
        udp_delay_ms: 0.0,
        open_ports: Vec::new(),
        rst_closed: false,
        tcp_rtt_ms: 0.0,
        http: Vec::new(),
        first_seen: old,
    };
    fn with_vendor(p: &mut HostProfile, rng: &mut Rng, v: &'static str) {
        p.mac = vendor_mac(rng, v);
        p.vendor = Some(v);
    }
    let ptr = |name: &str| Some(format!("{}.{suffix}.", name.to_ascii_lowercase()));
    match role {
        Role::Router => {
            with_vendor(&mut p, rng, "TP-Link");
            p.is_gateway = true;
            p.rtt_ms = wired;
            p.open_ports = vec![53, 80, 443];
            p.http = vec![
                http(80, "Router admin", "httpd"),
                http(443, "Router admin", "httpd"),
            ];
            p.ssdp = Some(ssdp(
                1900,
                "/rootDesc.xml",
                upnp(
                    "InternetGatewayDevice",
                    "Home router",
                    "Demo Networks",
                    "WR-1800",
                ),
            ));
            p.ptr_name = ptr("router");
            p.first_seen = DEMO_NOW - 400 * DAY;
        }
        Role::SelfPc => {
            with_vendor(&mut p, rng, "Intel Corporate");
            p.is_self = true;
            p.neighbor = NeighborEntry::Absent;
            p.rtt_ms = 0.05;
            p.ttl = 128;
            p.nbstat = Some(NbstatAnswer {
                name: "DEMO-PC".into(),
                group: Some("WORKGROUP".into()),
                unit_id: p.mac,
            });
            p.open_ports = vec![135, 139, 445, 5357];
            p.rst_closed = true;
            p.first_seen = DEMO_NOW - 400 * DAY;
        }
        Role::WindowsPc => {
            n.pc += 1;
            let v = if n.pc.is_multiple_of(2) {
                "Dell"
            } else {
                "Intel Corporate"
            };
            with_vendor(&mut p, rng, v);
            let name = PC_NAMES
                .get(n.pc.saturating_sub(1) as usize)
                .map_or_else(|| format!("PC-{}", n.pc), |s| s.to_string());
            p.ttl = 128;
            p.rtt_ms = wired;
            // Windows Firewall drops echo on some PCs.
            p.icmp = n.pc % 3 != 1;
            p.nbstat = Some(NbstatAnswer {
                name: name.clone(),
                group: Some("WORKGROUP".into()),
                unit_id: Mac::ZERO,
            });
            p.ptr_name = ptr(&name);
            p.open_ports = if n.pc == 1 {
                vec![135, 139, 445, 3389]
            } else {
                vec![135, 139, 445, 5357]
            };
        }
        Role::MacBook => {
            with_vendor(&mut p, rng, "Apple");
            p.mdns_name = Some("MacBook-Air.local".into());
            p.mdns_services = vec!["_companion-link._tcp".into(), "_smb._tcp".into()];
            p.rst_closed = true;
            p.open_ports = vec![445];
        }
        Role::IPhone => {
            n.iphone += 1;
            p.mdns_name = Some(format!("{}.local", numbered("iPhone", n.iphone)));
            p.mdns_services = vec!["_companion-link._tcp".into()];
            p.open_ports = vec![62078];
            p.icmp = rng.chance(0.7);
            if n.iphone == 3 {
                p.first_seen = DEMO_NOW - DAY / 3;
            }
        }
        Role::Android => {
            n.android += 1;
            let tag = rng.next_u64() & 0xFFFF_FFFF;
            p.ptr_name = ptr(&format!("android-{tag:08x}"));
            if n.android == 2 {
                p.first_seen = DEMO_NOW - DAY;
            }
        }
        Role::IPad => {
            p.mdns_name = Some("iPad.local".into());
            p.mdns_services = vec!["_companion-link._tcp".into()];
            p.open_ports = vec![62078];
        }
        Role::Printer => {
            n.printer += 1;
            let v = if n.printer % 2 == 1 {
                "Hewlett Packard"
            } else {
                "Brother Industries"
            };
            with_vendor(&mut p, rng, v);
            // NetBIOS names hold 15 characters: "OFFICE-PRINTER-2" would
            // show up cut to "OFFICE-PRINTER-", so the extra printers of the
            // wide demo get a shorter name.
            let name = if n.printer <= 1 {
                "Office-Printer".to_string()
            } else {
                numbered("Printer", n.printer)
            };
            p.rtt_ms = wifi;
            p.mdns_name = Some(format!("{name}.local"));
            p.mdns_services = vec![
                "_ipp._tcp".into(),
                "_printer._tcp".into(),
                "_http._tcp".into(),
            ];
            p.nbstat = Some(NbstatAnswer {
                name: name.to_ascii_uppercase(),
                group: Some("WORKGROUP".into()),
                unit_id: p.mac,
            });
            p.open_ports = vec![80, 443, 631, 9100];
            p.rst_closed = true;
            p.http = vec![
                http(80, "Printer status", "printer-httpd"),
                http(443, "Printer status", "printer-httpd"),
            ];
        }
        Role::Tv => {
            with_vendor(&mut p, rng, "Google");
            p.mdns_services = vec!["_googlecast._tcp".into()];
            p.open_ports = vec![8008, 8009];
            p.ssdp = Some(ssdp(
                8008,
                "/ssdp/device-desc.xml",
                upnp("MediaRenderer", "Living room TV", "Demo TV", "Cast TV"),
            ));
        }
        Role::AppleTv => {
            with_vendor(&mut p, rng, "Apple");
            p.rtt_ms = wired;
            p.mdns_name = Some("Bedroom.local".into());
            p.mdns_services = vec![
                "_airplay._tcp".into(),
                "_raop._tcp".into(),
                "_companion-link._tcp".into(),
            ];
            p.open_ports = vec![5000];
            p.rst_closed = true;
        }
        Role::Speaker => {
            with_vendor(&mut p, rng, "Sonos");
            p.ssdp = Some(ssdp(
                1400,
                "/xml/device_description.xml",
                upnp("ZonePlayer", "Kitchen", "Sonos, Inc.", "One"),
            ));
            p.open_ports = vec![];
            p.rst_closed = true;
        }
        Role::Nas => {
            with_vendor(&mut p, rng, "Synology");
            p.rtt_ms = wired;
            p.nbstat = Some(NbstatAnswer {
                name: "DISKSTATION".into(),
                group: Some("WORKGROUP".into()),
                unit_id: Mac::ZERO,
            });
            p.ptr_name = ptr("diskstation");
            p.mdns_services = vec![
                "_smb._tcp".into(),
                "_afpovertcp._tcp".into(),
                "_http._tcp".into(),
            ];
            p.open_ports = vec![22, 80, 139, 443, 445, 5000];
            p.rst_closed = true;
            p.http = vec![
                http(80, "DiskStation", "nginx"),
                http(443, "DiskStation", "nginx"),
                http(5000, "DiskStation", "nginx"),
            ];
            p.ssdp = Some(ssdp(
                5000,
                "/ssdp/desc-DSM-eth0.xml",
                upnp("Basic", "DiskStation", "Synology", "DS220"),
            ));
            p.first_seen = DEMO_NOW - 380 * DAY;
        }
        Role::Plug => {
            n.plug += 1;
            with_vendor(&mut p, rng, "Espressif");
            p.rtt_ms = iot;
            let b = p.mac.bytes();
            p.ptr_name = ptr(&format!("esp-{:02x}{:02x}{:02x}", b[3], b[4], b[5]));
            p.open_ports = vec![80];
            p.rst_closed = true;
            p.http = vec![http(80, &numbered("Smart plug", n.plug), "esp-httpd")];
            if n.plug == 7 {
                p.first_seen = DEMO_NOW - 2 * 3600;
            }
        }
        Role::HomeKitBridge => {
            with_vendor(&mut p, rng, "Espressif");
            p.rtt_ms = iot;
            p.mdns_name = Some("Bridge.local".into());
            p.mdns_services = vec!["_hap._tcp".into()];
        }
        Role::PiDesktop | Role::PiServer => {
            n.pi += 1;
            let v = if role == Role::PiDesktop {
                "Raspberry Pi Foundation"
            } else {
                "Raspberry Pi Trading"
            };
            with_vendor(&mut p, rng, v);
            p.rtt_ms = wired;
            p.rst_closed = true;
            if role == Role::PiDesktop {
                p.mdns_name = Some(format!("{}.local", numbered("raspberrypi", n.pi)));
                p.open_ports = vec![22, 80];
                p.http = vec![http(80, "Home dashboard", "nginx")];
            } else {
                p.ptr_name = ptr(&numbered("homeserver", n.pi));
                p.open_ports = vec![22];
            }
        }
        Role::Camera => {
            n.camera += 1;
            with_vendor(&mut p, rng, "Hikvision");
            p.rtt_ms = wifi;
            p.open_ports = vec![80, 554];
            p.http = vec![http(80, &numbered("Web camera", n.camera), "webs")];
            if n.camera == 2 {
                p.first_seen = DEMO_NOW - 5 * 3600;
            }
        }
        Role::Switch => {
            with_vendor(&mut p, rng, "Nintendo");
        }
        Role::PlayStation => {
            with_vendor(&mut p, rng, "Sony Interactive Entertainment");
            p.icmp = false;
        }
        Role::Repeater => {
            with_vendor(&mut p, rng, "TP-Link");
            p.open_ports = vec![80];
            p.http = vec![http(80, "Range extender", "httpd")];
        }
        Role::Silent => {
            n.silent += 1;
            p.icmp = n.silent.is_multiple_of(2);
        }
        Role::Stale => {
            p.neighbor = NeighborEntry::Stale;
            p.icmp = false;
        }
    }
    p.arp_delay_ms = (p.rtt_ms * 0.6).max(0.2);
    p.udp_delay_ms = p.rtt_ms + rng.range_f32(1.0, 25.0);
    p.tcp_rtt_ms = p.rtt_ms * 1.1;
    if !p.icmp {
        // Without echo the round trip is still needed for TCP.
        p.tcp_rtt_ms = p.tcp_rtt_ms.max(0.3);
    }
    p
}

/// Whether an address is usable for a demo host: not the network or
/// broadcast address, never a `.251` (kept free for exclusion tests) and
/// not taken.
fn free(ip: Ipv4Addr, net: Ipv4Net, taken: &[Ipv4Addr]) -> bool {
    ip != net.first() && ip != net.last() && ip.octets()[3] != 251 && !taken.contains(&ip)
}

/// A random free address of the network, preferring `lo..hi` offsets.
fn random_ip(rng: &mut Rng, net: Ipv4Net, lo: u32, hi: u32, taken: &[Ipv4Addr]) -> Ipv4Addr {
    let base = u32::from(net.first());
    for _ in 0..10_000 {
        let off = lo + rng.below(u64::from(hi.saturating_sub(lo).max(1))) as u32;
        let ip = Ipv4Addr::from(base.wrapping_add(off));
        if net.contains(ip) && free(ip, net, taken) {
            return ip;
        }
    }
    // Dense fallback: the first free address.
    (1..net.size().saturating_sub(1) as u32)
        .map(|o| Ipv4Addr::from(base.wrapping_add(o)))
        .find(|&ip| free(ip, net, taken))
        .unwrap_or(net.first())
}

/// The demo network for a seed (see the module docs).
pub fn demo_network(seed: u64, wide: bool) -> DemoNetwork {
    let mut rng = Rng::new(seed);
    let (net, prefix) = if wide {
        (Ipv4Net::new(Ipv4Addr::new(192, 168, 76, 0), 22), 22)
    } else {
        (Ipv4Net::new(Ipv4Addr::new(192, 168, 77, 0), 24), 24)
    };
    let suffix = "home.lan";
    let mut roles: Vec<Role> = BASE_ROLES.to_vec();
    if wide {
        for _ in 0..82 {
            if let Some(&r) = rng.pick(&WIDE_ROLES) {
                roles.push(r);
            }
        }
    }
    let gateway_ip = Ipv4Addr::from(u32::from(net.first()) + 1);
    let size = net.size().saturating_sub(1) as u32;
    let mut taken: Vec<Ipv4Addr> = Vec::with_capacity(roles.len());
    let mut counters = Counters::default();
    let mut profiles: Vec<HostProfile> = Vec::with_capacity(roles.len());
    for (i, &role) in roles.iter().enumerate() {
        let ip = match role {
            Role::Router => gateway_ip,
            // An interior .255 that is a real host inside the /22.
            _ if wide && i == BASE_ROLES.len() => Ipv4Addr::new(192, 168, 77, 255),
            // Infrastructure low, DHCP clients above.
            Role::Nas | Role::Printer | Role::PiServer => random_ip(&mut rng, net, 2, 20, &taken),
            _ => random_ip(&mut rng, net, 20, if wide { size } else { 254 }, &taken),
        };
        taken.push(ip);
        profiles.push(profile(&mut rng, role, ip, &mut counters, suffix));
    }
    // The device behind the repeater shares its MAC (MAC-NAT).
    let repeater_mac = roles
        .iter()
        .position(|&r| r == Role::Repeater)
        .and_then(|i| profiles.get(i))
        .map(|p| p.mac);
    if let (Some(mac), Some(i)) = (
        repeater_mac,
        roles.iter().position(|&r| r == Role::PlayStation),
    ) && let Some(p) = profiles.get_mut(i)
    {
        p.mac = mac;
        p.vendor = demo_vendor(mac);
    }
    profiles.sort_by_key(|p| u32::from(p.ip));

    let own = profiles.iter().find(|p| p.is_self);
    let gw = profiles.iter().find(|p| p.is_gateway);
    let adapter = DemoAdapter {
        name: "Ethernet".into(),
        computer_name: "DEMO-PC".into(),
        ip: own.map_or(Ipv4Addr::from(u32::from(net.first()) + 23), |p| p.ip),
        prefix,
        mac: own.map_or(Mac([0x02, 0, 0, 0, 0, 0x23]), |p| p.mac),
        gateway_ip,
        gateway_mac: gw.map_or(Mac([0x02, 0, 0, 0, 0, 0x01]), |p| p.mac),
        dns: vec![gateway_ip],
        dns_suffix: suffix.into(),
    };
    let mut hosts: Vec<Host> = profiles.iter().map(|p| p.to_host(&DEFAULT_PORTS)).collect();
    mark_shared_macs(&mut hosts);
    DemoNetwork {
        adapter,
        profiles,
        hosts,
    }
}

/// The in-memory known store of the demo, as it was before the demo scan:
/// an earlier baseline that holds every device first seen more than two
/// days before [`DEMO_NOW`] (so the newer ones show as new after the scan
/// is recorded), custom names on the NAS, the speaker and this PC, "Don't
/// probe" on the camera, and two devices that are now offline.
pub fn demo_known_store(net: &DemoNetwork) -> KnownStore {
    let ident = net.adapter.identity();
    let mut network = KnownNetwork::new(&ident, DEMO_NOW - 400 * DAY);
    network.label = Some("Home".into());
    network.last_scan = DEMO_NOW - DAY;
    network.scans = 57;
    let mut devices: Vec<KnownDevice> = Vec::new();
    for (p, h) in net.profiles.iter().zip(&net.hosts) {
        if !p.present() || p.first_seen > DEMO_NOW - 2 * DAY {
            continue;
        }
        let custom_name = match h.kind {
            DeviceKind::Nas => Some("Family NAS".to_string()),
            DeviceKind::Speaker => Some("Kitchen speaker".to_string()),
            _ if p.is_self => Some("My PC".to_string()),
            _ => None,
        };
        devices.push(KnownDevice {
            key: DeviceKey::for_host(h),
            mac: h.mac,
            last_ip: p.ip,
            ips: vec![p.ip],
            custom_name,
            last_name: h.display_name(None),
            kind: h.kind,
            first_seen: p.first_seen,
            last_seen: DEMO_NOW - DAY,
            seen_count: 20,
            acknowledged: true,
            no_probe: h.kind == DeviceKind::Camera,
        });
    }
    // Two devices that are not on the network today.
    let mut taken: Vec<Ipv4Addr> = net.profiles.iter().map(|p| p.ip).collect();
    let mut rng = Rng::new(u64::from(u32::from(net.adapter.ip)));
    let subnet = net.adapter.subnet();
    for (i, (name, kind, days)) in [
        ("Old laptop", DeviceKind::Computer, 12),
        ("Guest phone", DeviceKind::Phone, 3),
    ]
    .into_iter()
    .enumerate()
    {
        let ip = random_ip(&mut rng, subnet, 20, 254, &taken);
        taken.push(ip);
        let mac = Mac([0x02, 0xDE, 0x40, 0x00, 0x00, i as u8 + 1]);
        devices.push(KnownDevice {
            key: DeviceKey::Mac(mac),
            mac: Some(mac),
            last_ip: ip,
            ips: vec![ip],
            custom_name: (i == 0).then(|| name.to_string()),
            last_name: Some(name.replace(' ', "-")),
            kind,
            first_seen: DEMO_NOW - 200 * DAY,
            last_seen: DEMO_NOW - days * DAY,
            seen_count: 9,
            acknowledged: true,
            no_probe: false,
        });
    }
    devices.sort_by_key(|d| d.key);
    devices.dedup_by_key(|d| d.key);
    network.devices = devices;
    let mut store = KnownStore::new();
    store.version = STORE_VERSION;
    store.networks.push(network);
    store
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::HostState;

    #[test]
    fn rng_matches_ringscan() {
        // Same constants as RingScan's synth::Rng: first values for seed 1.
        let mut a = Rng::new(1);
        assert_eq!(a.next_u64(), 0x81bc_610d_115f_8513);
        assert_eq!(a.next_u64(), 0x022d_8194_34ed_d04e);
        assert_eq!(a.next_u64(), 0xd720_2067_0968_427f);
        let mut r = Rng::new(9);
        for _ in 0..1000 {
            assert!(r.below(7) < 7);
            let u = r.unit();
            assert!((0.0..1.0).contains(&u));
            let f = r.range_f32(2.0, 3.0);
            assert!((2.0..=3.0).contains(&f));
        }
        assert_eq!(r.below(0), 0);
        assert_eq!(r.pick::<u8>(&[]), None);
        assert!(!r.chance(0.0));
        assert!(r.chance(1.0));
    }

    #[test]
    fn deterministic_per_seed() {
        for wide in [false, true] {
            assert_eq!(demo_network(7, wide), demo_network(7, wide));
            assert_ne!(
                demo_network(7, wide).profiles,
                demo_network(8, wide).profiles
            );
        }
        let a = demo_known_store(&demo_network(7, false));
        assert_eq!(a, demo_known_store(&demo_network(7, false)));
    }

    #[test]
    fn narrow_network_shape() {
        for seed in 0..20 {
            let n = demo_network(seed, false);
            assert_eq!(n.profiles.len(), 38);
            assert_eq!(n.hosts.len(), 38);
            let subnet: Ipv4Net = "192.168.77.0/24".parse().unwrap();
            assert_eq!(n.adapter.subnet(), subnet);
            assert_eq!(n.adapter.gateway_ip, Ipv4Addr::new(192, 168, 77, 1));
            let mut ips: Vec<Ipv4Addr> = n.profiles.iter().map(|p| p.ip).collect();
            assert!(ips.windows(2).all(|w| w[0] < w[1]), "sorted and unique");
            ips.dedup();
            assert_eq!(ips.len(), 38);
            for (p, h) in n.profiles.iter().zip(&n.hosts) {
                assert_eq!(p.ip, h.ip);
                assert!(subnet.contains(p.ip) && p.ip.octets()[3] != 0 && p.ip.octets()[3] != 255);
                assert_ne!(p.ip.octets()[3], 251);
                assert!(p.mac.is_device());
                match p.vendor {
                    Some(v) => assert_eq!(demo_vendor(p.mac), Some(v)),
                    None => assert!(p.mac.is_local_admin()),
                }
                if p.present() {
                    assert_eq!(h.state, HostState::Alive, "{}", p.ip);
                } else {
                    assert_eq!(h.state, HostState::Unconfirmed);
                }
            }
            assert_eq!(n.hosts.iter().filter(|h| h.is_self).count(), 1);
            assert_eq!(n.hosts.iter().filter(|h| h.is_gateway).count(), 1);
            assert_eq!(n.hosts.iter().filter(|h| h.shared_mac).count(), 2);
            let kinds: Vec<DeviceKind> = n.hosts.iter().map(|h| h.kind).collect();
            for k in [
                DeviceKind::Router,
                DeviceKind::Computer,
                DeviceKind::Phone,
                DeviceKind::Tablet,
                DeviceKind::Printer,
                DeviceKind::Tv,
                DeviceKind::Media,
                DeviceKind::Speaker,
                DeviceKind::Camera,
                DeviceKind::Nas,
                DeviceKind::Server,
                DeviceKind::Sbc,
                DeviceKind::Iot,
                DeviceKind::Console,
                DeviceKind::Unknown,
            ] {
                assert!(kinds.contains(&k), "seed {seed}: no {k:?}");
            }
            let named = n
                .hosts
                .iter()
                .filter(|h| h.display_name(None).is_some())
                .count();
            assert!(named >= 20, "seed {seed}: {named} named");
            assert!(
                n.hosts
                    .iter()
                    .any(|h| h.http.iter().any(|x| x.title.is_some()))
            );
        }
    }

    #[test]
    fn wide_network_shape() {
        let n = demo_network(3, true);
        assert_eq!(n.adapter.prefix, 22);
        assert_eq!(n.profiles.len(), 120);
        let subnet = n.adapter.subnet();
        assert_eq!(subnet.to_string(), "192.168.76.0/22");
        assert!(n.profiles.iter().all(|p| subnet.contains(p.ip)));
        assert!(
            n.profiles
                .iter()
                .any(|p| p.ip == Ipv4Addr::new(192, 168, 77, 255))
        );
        let blocks: std::collections::BTreeSet<u8> =
            n.profiles.iter().map(|p| p.ip.octets()[2]).collect();
        assert_eq!(blocks.len(), 4, "hosts in every /24 block");
        // NetBIOS names hold at most 15 characters.
        for seed in 0..20 {
            for p in &demo_network(seed, true).profiles {
                if let Some(nb) = &p.nbstat {
                    assert!(nb.name.len() <= 15, "{}", nb.name);
                }
            }
        }
    }

    #[test]
    fn known_store_baseline_and_new() {
        let n = demo_network(1, false);
        let mut store = demo_known_store(&n);
        let id = n.adapter.identity().id();
        assert_eq!(store.networks.len(), 1);
        let net = store.network(&id).unwrap();
        assert!(net.devices.iter().all(|d| d.acknowledged));
        assert!(
            net.devices
                .iter()
                .any(|d| d.custom_name.as_deref() == Some("Family NAS"))
        );
        let offline = net.offline(&n.hosts);
        assert_eq!(offline.len(), 2);
        // Recording the demo scan flags the recently added devices as new.
        let out = store.record_scan(&n.adapter.identity(), &n.hosts, DEMO_NOW);
        assert!(!out.baseline);
        let recent = n
            .profiles
            .iter()
            .filter(|p| p.present() && p.first_seen > DEMO_NOW - 2 * DAY)
            .count();
        assert_eq!(out.new_devices.len(), recent);
        assert!(recent >= 3);
        // Round trip through JSON.
        let back = KnownStore::from_json(&store.to_json()).unwrap();
        assert_eq!(back.networks, store.networks);
    }

    #[test]
    fn demo_ouis_match_the_ieee_table() {
        // Every demo prefix is a real assignment, and classifying with the
        // embedded table's short vendor gives the same kind as the demo
        // name, so the simulator (which looks vendors up in the table)
        // agrees with the prebuilt hosts.
        for (p, name) in DEMO_OUIS {
            let mac = Mac([p[0], p[1], p[2], 0x12, 0x34, 0x56]);
            let ieee = crate::oui::vendor(mac);
            assert!(ieee.is_some(), "{name}: prefix not in the IEEE table");
        }
        for seed in [1, 2, 3] {
            let n = demo_network(seed, seed == 3);
            for (p, h) in n.profiles.iter().zip(&n.hosts) {
                let table = crate::oui::vendor(p.mac).map(crate::oui::short_vendor);
                assert_eq!(
                    classify(h, table),
                    h.kind,
                    "{} {:?} vs {:?}",
                    p.ip,
                    p.vendor,
                    table
                );
            }
        }
    }

    #[test]
    fn profiles_answer_consistently() {
        let n = demo_network(5, false);
        for p in &n.profiles {
            for &port in &p.open_ports {
                assert_eq!(
                    p.port_state(port),
                    if p.present() {
                        PortState::Open
                    } else {
                        PortState::Unreachable
                    }
                );
            }
            for x in &p.http {
                assert!(p.open_ports.contains(&x.port), "{} {}", p.ip, x.port);
            }
            assert!(p.rtt_ms.is_finite() && p.rtt_ms > 0.0);
            assert!(p.udp_delay_ms >= p.rtt_ms);
        }
    }
}
