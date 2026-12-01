//! The host model and its merge rules (SPEC.md §2.3).
//!
//! A [`Host`] is everything one scan learned about one IPv4 address. The
//! scan pipeline starts from [`Host::new`] and feeds evidence in whatever
//! order replies arrive through the `merge_*` methods. The rules make the
//! final host independent of that order (property-tested below):
//!
//! * evidence only accumulates: [`AliveBy`] bits are OR-ed, lists are
//!   unions, a known value is never replaced by "nothing";
//! * `rtt_ms` is the minimum ICMP round trip; while no echo reply has
//!   arrived it is the minimum TCP connect time of an Open or Closed port;
//!   `ttl` is the largest TTL seen in echo replies;
//! * each name slot keeps the first valid value; when two different valid
//!   values arrive within one scan, the smaller one (by `str` order) wins,
//!   so the outcome does not depend on arrival order;
//! * the MAC from the neighbor table (ARP) beats the NBSTAT UNIT_ID; two
//!   different MACs from the same source keep the smaller;
//! * per port, a definitive answer beats a timeout: Open > Closed >
//!   Unreachable > Filtered; the port's RTT is the minimum seen;
//! * HTTP results are one per (port, TLS); a result with a title beats one
//!   without, otherwise the smaller (derived `Ord`) wins;
//! * UPnP fields merge one by one with the same "smaller wins" rule;
//! * mDNS service types are a sorted set of at most
//!   [`MAX_MDNS_SERVICES`] entries (the smallest ones).
//!
//! Every string from the network goes through
//! [`sanitize_name`](crate::text::sanitize_name) here, at merge time.
//!
//! Hosts that share one MAC (repeater MAC-NAT, proxy ARP) are found across
//! the whole host list by [`mark_shared_macs`].

use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::Mac;
use crate::text::sanitize_opt;

/// Longest name kept (characters, after sanitizing).
pub const MAX_NAME_CHARS: usize = 64;
/// Longest HTTP title kept.
pub const MAX_TITLE_CHARS: usize = 120;
/// Longest HTTP `Server` header and UPnP field kept.
pub const MAX_FIELD_CHARS: usize = 80;
/// Longest mDNS service type kept.
pub const MAX_SERVICE_CHARS: usize = 63;
/// Most mDNS service types kept per host.
pub const MAX_MDNS_SERVICES: usize = 16;

/// Serde adapters for core types that carry no serde impls of their own
/// (MAC as `"AA:BB:CC:DD:EE:FF"`, networks as `"192.0.2.0/24"`).
pub mod ser {
    /// `Mac` as its colon string.
    pub mod mac {
        use serde::{Deserialize, Deserializer, Serializer};

        use crate::Mac;

        /// Serializes a MAC as `AA:BB:CC:DD:EE:FF`.
        pub fn serialize<S: Serializer>(mac: &Mac, s: S) -> Result<S::Ok, S::Error> {
            s.collect_str(mac)
        }

        /// Parses any spelling [`Mac`]'s `FromStr` accepts.
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Mac, D::Error> {
            let s = String::deserialize(d)?;
            s.parse().map_err(serde::de::Error::custom)
        }
    }

    /// `Option<Mac>` as its colon string or `null`.
    pub mod opt_mac {
        use serde::{Deserialize, Deserializer, Serializer};

        use crate::Mac;

        /// Serializes `Some(mac)` as a string, `None` as `null`.
        pub fn serialize<S: Serializer>(mac: &Option<Mac>, s: S) -> Result<S::Ok, S::Error> {
            match mac {
                Some(m) => s.collect_str(m),
                None => s.serialize_none(),
            }
        }

        /// Reads a string or `null`.
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Mac>, D::Error> {
            match Option::<String>::deserialize(d)? {
                Some(s) => s.parse().map(Some).map_err(serde::de::Error::custom),
                None => Ok(None),
            }
        }
    }

    /// `Ipv4Net` as `a.b.c.d/len`.
    pub mod net {
        use serde::{Deserialize, Deserializer, Serializer};

        use crate::Ipv4Net;

        /// Serializes a network as `a.b.c.d/len`.
        pub fn serialize<S: Serializer>(net: &Ipv4Net, s: S) -> Result<S::Ok, S::Error> {
            s.collect_str(net)
        }

        /// Parses `a.b.c.d/len` (host bits are cleared).
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Ipv4Net, D::Error> {
            let s = String::deserialize(d)?;
            s.parse().map_err(serde::de::Error::custom)
        }
    }
}

/// What the scan concluded about an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostState {
    /// Answered something (see [`AliveBy`]).
    Alive,
    /// Only a stale neighbor-cache entry, no reply yet.
    Unconfirmed,
    /// Nothing at all.
    #[default]
    NoResponse,
    /// A remembered device that did not answer this time.
    OfflineKnown,
}

impl HostState {
    /// Merge rank: the higher state wins (Alive > Unconfirmed > OfflineKnown
    /// > NoResponse).
    fn rank(self) -> u8 {
        match self {
            HostState::NoResponse => 0,
            HostState::OfflineKnown => 1,
            HostState::Unconfirmed => 2,
            HostState::Alive => 3,
        }
    }

    /// Stable lower-case name (`alive`, `unconfirmed`, `no_response`,
    /// `offline_known`), as in the exports.
    pub fn as_str(self) -> &'static str {
        match self {
            HostState::Alive => "alive",
            HostState::Unconfirmed => "unconfirmed",
            HostState::NoResponse => "no_response",
            HostState::OfflineKnown => "offline_known",
        }
    }
}

/// Bit set of the evidence that a host is alive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AliveBy(pub u8);

impl AliveBy {
    /// A reachable neighbor-table entry (ARP reply).
    pub const ARP: AliveBy = AliveBy(1);
    /// An ICMP echo reply.
    pub const ICMP: AliveBy = AliveBy(2);
    /// A TCP SYN-ACK or RST.
    pub const TCP: AliveBy = AliveBy(4);
    /// A UDP reply (NBSTAT, mDNS, SSDP).
    pub const UDP: AliveBy = AliveBy(8);
    /// This computer.
    pub const SELF: AliveBy = AliveBy(16);
    /// Every flag with its stable lower-case name, in display order.
    pub const NAMED: [(AliveBy, &'static str); 5] = [
        (AliveBy::ARP, "arp"),
        (AliveBy::ICMP, "icmp"),
        (AliveBy::TCP, "tcp"),
        (AliveBy::UDP, "udp"),
        (AliveBy::SELF, "self"),
    ];

    /// No evidence.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether every bit of `other` is set.
    pub fn contains(self, other: AliveBy) -> bool {
        self.0 & other.0 == other.0 && other.0 != 0
    }

    /// Adds the bits of `other`.
    pub fn insert(&mut self, other: AliveBy) {
        self.0 |= other.0;
    }

    /// The names of the set flags (`["arp", "icmp"]`).
    pub fn names(self) -> Vec<&'static str> {
        AliveBy::NAMED
            .iter()
            .filter(|(f, _)| self.contains(*f))
            .map(|(_, n)| *n)
            .collect()
    }
}

impl std::ops::BitOr for AliveBy {
    type Output = AliveBy;

    fn bitor(self, rhs: AliveBy) -> AliveBy {
        AliveBy(self.0 | rhs.0)
    }
}

/// Where a name came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameSource {
    /// The user's own name for the device (known store).
    Custom,
    /// NetBIOS NBSTAT unique name (suffix 0x00).
    Nbns,
    /// NetBIOS group name (the workgroup); never used as a display name.
    NbnsGroup,
    /// mDNS reverse lookup (`name.local`).
    Mdns,
    /// DNS PTR from the adapter's DNS servers.
    Dns,
    /// UPnP friendlyName from the SSDP description.
    Ssdp,
}

impl NameSource {
    /// Stable lower-case name (`custom`, `nbns`, …).
    pub fn as_str(self) -> &'static str {
        match self {
            NameSource::Custom => "custom",
            NameSource::Nbns => "nbns",
            NameSource::NbnsGroup => "nbns_group",
            NameSource::Mdns => "mdns",
            NameSource::Dns => "dns",
            NameSource::Ssdp => "ssdp",
        }
    }
}

/// The names found for a host, one slot per source.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Names {
    /// NBSTAT unique name.
    pub nbns: Option<String>,
    /// NBSTAT group (workgroup / domain).
    pub nbns_group: Option<String>,
    /// mDNS name as received (`MacBook-Air.local`).
    pub mdns: Option<String>,
    /// DNS PTR name as received (`nas.home.lan.`).
    pub dns: Option<String>,
    /// UPnP friendlyName.
    pub ssdp: Option<String>,
}

impl Names {
    /// The slot of a source (`Custom` has none and gives `None`).
    pub fn get(&self, source: NameSource) -> Option<&str> {
        match source {
            NameSource::Custom => None,
            NameSource::Nbns => self.nbns.as_deref(),
            NameSource::NbnsGroup => self.nbns_group.as_deref(),
            NameSource::Mdns => self.mdns.as_deref(),
            NameSource::Dns => self.dns.as_deref(),
            NameSource::Ssdp => self.ssdp.as_deref(),
        }
    }

    fn slot(&mut self, source: NameSource) -> Option<&mut Option<String>> {
        match source {
            NameSource::Custom => None,
            NameSource::Nbns => Some(&mut self.nbns),
            NameSource::NbnsGroup => Some(&mut self.nbns_group),
            NameSource::Mdns => Some(&mut self.mdns),
            NameSource::Dns => Some(&mut self.dns),
            NameSource::Ssdp => Some(&mut self.ssdp),
        }
    }

    /// Whether no slot is set.
    pub fn is_empty(&self) -> bool {
        self.nbns.is_none()
            && self.nbns_group.is_none()
            && self.mdns.is_none()
            && self.dns.is_none()
            && self.ssdp.is_none()
    }
}

/// The result of one TCP connect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    /// SYN-ACK: something listens.
    Open,
    /// RST: nothing listens, but the host is alive.
    Closed,
    /// No answer before the deadline.
    Filtered,
    /// ICMP host/network unreachable.
    Unreachable,
}

impl PortState {
    /// Merge rank: a definitive answer beats a timeout.
    fn rank(self) -> u8 {
        match self {
            PortState::Filtered => 0,
            PortState::Unreachable => 1,
            PortState::Closed => 2,
            PortState::Open => 3,
        }
    }

    /// Whether this answer proves the host is alive (Open or Closed).
    pub fn proves_alive(self) -> bool {
        matches!(self, PortState::Open | PortState::Closed)
    }

    /// Stable lower-case name (`open`, `closed`, `filtered`,
    /// `unreachable`).
    pub fn as_str(self) -> &'static str {
        match self {
            PortState::Open => "open",
            PortState::Closed => "closed",
            PortState::Filtered => "filtered",
            PortState::Unreachable => "unreachable",
        }
    }
}

/// One probed TCP port.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct PortInfo {
    /// The port.
    pub port: u16,
    /// What the connect returned.
    pub state: PortState,
    /// Connect time for Open / Closed, if measured.
    pub rtt_ms: Option<f32>,
}

/// The head of one HTTP(S) response.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HttpInfo {
    /// The port.
    pub port: u16,
    /// HTTPS (WinHTTP) instead of plain HTTP.
    pub tls: bool,
    /// The status code (`0` if the head could not be parsed).
    pub status: u16,
    /// The page title, sanitized.
    pub title: Option<String>,
    /// The `Server` header, sanitized.
    pub server: Option<String>,
}

/// Fields of a UPnP device description (SSDP LOCATION XML).
#[derive(Clone, Debug, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct UpnpInfo {
    /// `friendlyName`.
    pub friendly_name: Option<String>,
    /// `manufacturer`.
    pub manufacturer: Option<String>,
    /// `modelName`.
    pub model_name: Option<String>,
    /// `modelNumber`.
    pub model_number: Option<String>,
    /// `deviceType` (`urn:schemas-upnp-org:device:MediaRenderer:1`).
    pub device_type: Option<String>,
}

impl UpnpInfo {
    /// Whether no field is set.
    pub fn is_empty(&self) -> bool {
        self.friendly_name.is_none()
            && self.manufacturer.is_none()
            && self.model_name.is_none()
            && self.model_number.is_none()
            && self.device_type.is_none()
    }
}

impl From<crate::proto::ssdp::DeviceDesc> for UpnpInfo {
    /// The parsed description's fields (still unsanitized; see
    /// [`Host::merge_upnp`]).
    fn from(d: crate::proto::ssdp::DeviceDesc) -> UpnpInfo {
        UpnpInfo {
            friendly_name: d.friendly_name,
            manufacturer: d.manufacturer,
            model_name: d.model_name,
            model_number: d.model_number,
            device_type: d.device_type,
        }
    }
}

/// What kind of device a host is (SPEC.md §4.6, see
/// [`classify`](crate::classify::classify)). This computer and the
/// gateway are flags on [`Host`], not kinds: they classify as `Computer`
/// and `Router`.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    /// Router, access point, gateway.
    Router,
    /// Desktop or laptop.
    Computer,
    /// Phone.
    Phone,
    /// Tablet.
    Tablet,
    /// Printer or scanner.
    Printer,
    /// TV or cast receiver.
    Tv,
    /// Media streamer / AirPlay receiver.
    Media,
    /// Network speaker.
    Speaker,
    /// IP camera.
    Camera,
    /// Network storage.
    Nas,
    /// Headless server (SSH only).
    Server,
    /// Single-board computer (Raspberry Pi…).
    Sbc,
    /// Smart plug, sensor, other IoT.
    Iot,
    /// Game console.
    Console,
    /// An Apple device of undetermined type.
    Apple,
    /// Not enough evidence.
    #[default]
    Unknown,
}

impl DeviceKind {
    /// Every kind, in declaration order.
    pub const ALL: [DeviceKind; 16] = [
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
        DeviceKind::Apple,
        DeviceKind::Unknown,
    ];

    /// Stable lower-case name, as serialized (`router`, `nas`, …).
    pub fn as_str(self) -> &'static str {
        match self {
            DeviceKind::Router => "router",
            DeviceKind::Computer => "computer",
            DeviceKind::Phone => "phone",
            DeviceKind::Tablet => "tablet",
            DeviceKind::Printer => "printer",
            DeviceKind::Tv => "tv",
            DeviceKind::Media => "media",
            DeviceKind::Speaker => "speaker",
            DeviceKind::Camera => "camera",
            DeviceKind::Nas => "nas",
            DeviceKind::Server => "server",
            DeviceKind::Sbc => "sbc",
            DeviceKind::Iot => "iot",
            DeviceKind::Console => "console",
            DeviceKind::Apple => "apple",
            DeviceKind::Unknown => "unknown",
        }
    }
}

/// Where a MAC address came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MacSource {
    /// The neighbor table (ARP): authoritative.
    Arp,
    /// The NBSTAT UNIT_ID field: often zero or wrong.
    Nbstat,
}

/// Everything one scan learned about one address (SPEC.md §2.3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Host {
    /// The address.
    pub ip: Ipv4Addr,
    /// The MAC, if known.
    #[serde(with = "ser::opt_mac", default)]
    pub mac: Option<Mac>,
    /// Whether `mac` came from the neighbor table (ARP) rather than NBSTAT.
    #[serde(default)]
    pub mac_from_arp: bool,
    /// Overall state.
    #[serde(default)]
    pub state: HostState,
    /// Evidence of life.
    #[serde(default)]
    pub alive_by: AliveBy,
    /// This computer.
    #[serde(default)]
    pub is_self: bool,
    /// The adapter's default gateway.
    #[serde(default)]
    pub is_gateway: bool,
    /// Best round trip in milliseconds (ICMP, else TCP connect).
    #[serde(default)]
    pub rtt_ms: Option<f32>,
    /// Whether `rtt_ms` is an ICMP round trip.
    #[serde(default)]
    pub rtt_icmp: bool,
    /// TTL of the echo replies.
    #[serde(default)]
    pub ttl: Option<u8>,
    /// Names by source.
    #[serde(default)]
    pub names: Names,
    /// Probed TCP ports, ascending, one per port.
    #[serde(default)]
    pub ports: Vec<PortInfo>,
    /// HTTP heads, sorted by (port, tls), one per pair.
    #[serde(default)]
    pub http: Vec<HttpInfo>,
    /// UPnP description.
    #[serde(default)]
    pub upnp: Option<UpnpInfo>,
    /// mDNS service types (`_ipp._tcp`), sorted, ≤ 16.
    #[serde(default)]
    pub mdns_services: Vec<String>,
    /// The MAC also appears on another IP (see [`mark_shared_macs`]).
    #[serde(default)]
    pub shared_mac: bool,
    /// Device kind (set by the pipeline with
    /// [`classify`](crate::classify::classify)).
    #[serde(default)]
    pub kind: DeviceKind,
}

/// "Smaller wins" merge of an optional string slot.
fn merge_min(slot: &mut Option<String>, value: Option<String>) {
    if let Some(v) = value {
        match slot {
            Some(cur) if cur.as_str() <= v.as_str() => {}
            _ => *slot = Some(v),
        }
    }
}

/// A usable round-trip value: finite and not negative.
fn valid_rtt(ms: f32) -> Option<f32> {
    (ms.is_finite() && ms >= 0.0).then_some(ms)
}

fn min_opt(a: Option<f32>, b: Option<f32>) -> Option<f32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

/// Normalizes an mDNS service type: sanitized, lower case, without a
/// trailing `.local` or dot (`_IPP._tcp.local.` → `_ipp._tcp`).
pub fn normalize_service(s: &str) -> Option<String> {
    let clean = sanitize_opt(s, MAX_SERVICE_CHARS + 7)?.to_ascii_lowercase();
    let trimmed = clean.trim_end_matches('.');
    let trimmed = trimmed.strip_suffix(".local").unwrap_or(trimmed);
    let out: String = trimmed.chars().take(MAX_SERVICE_CHARS).collect();
    (!out.is_empty() && !out.contains(' ')).then_some(out)
}

impl Host {
    /// A host with no evidence.
    pub fn new(ip: Ipv4Addr) -> Host {
        Host {
            ip,
            mac: None,
            mac_from_arp: false,
            state: HostState::NoResponse,
            alive_by: AliveBy::default(),
            is_self: false,
            is_gateway: false,
            rtt_ms: None,
            rtt_icmp: false,
            ttl: None,
            names: Names::default(),
            ports: Vec::new(),
            http: Vec::new(),
            upnp: None,
            mdns_services: Vec::new(),
            shared_mac: false,
            kind: DeviceKind::Unknown,
        }
    }

    /// Whether any evidence of life arrived.
    pub fn is_alive(&self) -> bool {
        self.state == HostState::Alive
    }

    /// Adds liveness evidence; the state becomes `Alive`.
    pub fn add_alive(&mut self, by: AliveBy) {
        if by.is_empty() {
            return;
        }
        self.alive_by.insert(by);
        self.state = HostState::Alive;
    }

    /// Raises the state (Alive > Unconfirmed > OfflineKnown > NoResponse);
    /// never lowers it, and a host with evidence stays `Alive`.
    pub fn merge_state(&mut self, state: HostState) {
        if state.rank() > self.state.rank() {
            self.state = state;
        }
        if !self.alive_by.is_empty() {
            self.state = HostState::Alive;
        }
    }

    /// Marks this computer (alive by [`AliveBy::SELF`]).
    pub fn mark_self(&mut self) {
        self.is_self = true;
        self.add_alive(AliveBy::SELF);
    }

    /// Marks the default gateway (no liveness by itself).
    pub fn mark_gateway(&mut self) {
        self.is_gateway = true;
    }

    /// An ICMP echo reply. A non-finite or negative RTT still proves life
    /// but is not recorded.
    pub fn merge_echo(&mut self, rtt_ms: f32, ttl: Option<u8>) {
        self.add_alive(AliveBy::ICMP);
        if let Some(rtt) = valid_rtt(rtt_ms) {
            if self.rtt_icmp {
                self.rtt_ms = min_opt(self.rtt_ms, Some(rtt));
            } else {
                self.rtt_ms = Some(rtt);
                self.rtt_icmp = true;
            }
        }
        if let Some(t) = ttl {
            self.ttl = Some(self.ttl.map_or(t, |cur| cur.max(t)));
        }
    }

    /// A neighbor-table entry: `reachable` = a resolved (Reachable,
    /// Permanent) entry, which proves life; otherwise (Stale, Delay, Probe)
    /// the host becomes at least `Unconfirmed`. The MAC counts as ARP.
    pub fn merge_neighbor(&mut self, mac: Option<Mac>, reachable: bool) {
        if let Some(m) = mac {
            self.set_mac(m, MacSource::Arp);
        }
        if reachable {
            self.add_alive(AliveBy::ARP);
        } else {
            self.merge_state(HostState::Unconfirmed);
        }
    }

    /// A MAC from a source. Group, all-zero and broadcast addresses are
    /// ignored; ARP beats NBSTAT; two MACs from the same source keep the
    /// smaller.
    pub fn set_mac(&mut self, mac: Mac, source: MacSource) {
        if !mac.is_device() {
            return;
        }
        let arp = source == MacSource::Arp;
        let replace = match self.mac {
            None => true,
            Some(cur) => match (self.mac_from_arp, arp) {
                (false, true) => true,
                (true, false) => false,
                _ => mac < cur,
            },
        };
        if replace {
            self.mac = Some(mac);
            self.mac_from_arp = arp;
        }
    }

    /// A name from a source (sanitized; empty names are ignored; see the
    /// module docs for conflicts). `Custom` names are not stored on the
    /// host (they live in the known store) and are ignored.
    pub fn merge_name(&mut self, source: NameSource, value: &str) {
        let value = sanitize_opt(value, MAX_NAME_CHARS);
        if let Some(slot) = self.names.slot(source) {
            merge_min(slot, value);
        }
    }

    /// A parsed NBSTAT reply: proves life (UDP), gives the NetBIOS host
    /// name and workgroup, and the UNIT_ID as a (weak) MAC.
    pub fn merge_nbstat(&mut self, reply: &crate::proto::nbstat::NbStat) {
        self.merge_udp_alive();
        if let Some(n) = reply.host_name() {
            self.merge_name(NameSource::Nbns, n);
        }
        if let Some(g) = reply.workgroup() {
            self.merge_name(NameSource::NbnsGroup, g);
        }
        if let Some(m) = reply.unit_mac() {
            self.set_mac(m, MacSource::Nbstat);
        }
    }

    /// A UDP reply that proves life (NBSTAT, mDNS, SSDP).
    pub fn merge_udp_alive(&mut self) {
        self.add_alive(AliveBy::UDP);
    }

    /// A TCP connect result. Open and Closed prove life ([`AliveBy::TCP`]),
    /// and their RTT is the host's RTT until an echo reply arrives.
    pub fn merge_port(&mut self, port: u16, state: PortState, rtt_ms: Option<f32>) {
        let rtt = rtt_ms.and_then(valid_rtt).filter(|_| state.proves_alive());
        if state.proves_alive() {
            self.add_alive(AliveBy::TCP);
            if !self.rtt_icmp {
                self.rtt_ms = min_opt(self.rtt_ms, rtt);
            }
        }
        match self.ports.binary_search_by_key(&port, |p| p.port) {
            Ok(i) => {
                if let Some(p) = self.ports.get_mut(i) {
                    match state.rank().cmp(&p.state.rank()) {
                        Ordering::Greater => {
                            p.state = state;
                            p.rtt_ms = rtt;
                        }
                        Ordering::Equal => p.rtt_ms = min_opt(p.rtt_ms, rtt),
                        Ordering::Less => {}
                    }
                }
            }
            Err(i) => self.ports.insert(
                i,
                PortInfo {
                    port,
                    state,
                    rtt_ms: rtt,
                },
            ),
        }
    }

    /// The open ports, ascending.
    pub fn open_ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.ports
            .iter()
            .filter(|p| p.state == PortState::Open)
            .map(|p| p.port)
    }

    /// Whether `port` was found open.
    pub fn has_open(&self, port: u16) -> bool {
        self.ports
            .binary_search_by_key(&port, |p| p.port)
            .ok()
            .and_then(|i| self.ports.get(i))
            .is_some_and(|p| p.state == PortState::Open)
    }

    /// An HTTP head (title and server are sanitized here).
    pub fn merge_http(&mut self, info: HttpInfo) {
        let info = HttpInfo {
            title: info
                .title
                .as_deref()
                .and_then(|t| sanitize_opt(t, MAX_TITLE_CHARS)),
            server: info
                .server
                .as_deref()
                .and_then(|t| sanitize_opt(t, MAX_FIELD_CHARS)),
            ..info
        };
        match self
            .http
            .binary_search_by(|h| (h.port, h.tls).cmp(&(info.port, info.tls)))
        {
            Ok(i) => {
                if let Some(cur) = self.http.get_mut(i) {
                    let better = match (info.title.is_some(), cur.title.is_some()) {
                        (true, false) => true,
                        (false, true) => false,
                        _ => info < *cur,
                    };
                    if better {
                        *cur = info;
                    }
                }
            }
            Err(i) => self.http.insert(i, info),
        }
    }

    /// A UPnP description (fields sanitized, merged one by one).
    pub fn merge_upnp(&mut self, info: &UpnpInfo) {
        let clean =
            |v: &Option<String>| v.as_deref().and_then(|s| sanitize_opt(s, MAX_FIELD_CHARS));
        let mut cur = self.upnp.take().unwrap_or_default();
        merge_min(&mut cur.friendly_name, clean(&info.friendly_name));
        merge_min(&mut cur.manufacturer, clean(&info.manufacturer));
        merge_min(&mut cur.model_name, clean(&info.model_name));
        merge_min(&mut cur.model_number, clean(&info.model_number));
        merge_min(&mut cur.device_type, clean(&info.device_type));
        self.upnp = (!cur.is_empty()).then_some(cur);
        if let Some(name) = info.friendly_name.as_deref() {
            self.merge_name(NameSource::Ssdp, name);
        }
    }

    /// mDNS service types (normalized with [`normalize_service`]); the set
    /// keeps the [`MAX_MDNS_SERVICES`] smallest.
    pub fn merge_mdns_services<I, S>(&mut self, services: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for s in services {
            if let Some(n) = normalize_service(s.as_ref())
                && let Err(i) = self.mdns_services.binary_search(&n)
            {
                self.mdns_services.insert(i, n);
            }
        }
        self.mdns_services.truncate(MAX_MDNS_SERVICES);
    }

    /// Whether an mDNS service type such as `_ipp._tcp` (or just `_ipp`)
    /// was advertised.
    pub fn has_service(&self, prefix: &str) -> bool {
        self.mdns_services
            .iter()
            .any(|s| s == prefix || s.strip_prefix(prefix).is_some_and(|r| r.starts_with('.')))
    }

    /// Merges everything another snapshot of the same address knows (used
    /// for rescans merged by IP). Order-independent like the other merges.
    pub fn merge_host(&mut self, other: &Host) {
        if other.ip != self.ip {
            return;
        }
        if let Some(m) = other.mac {
            let src = if other.mac_from_arp {
                MacSource::Arp
            } else {
                MacSource::Nbstat
            };
            self.set_mac(m, src);
        }
        self.alive_by.insert(other.alive_by);
        self.merge_state(other.state);
        self.is_self |= other.is_self;
        self.is_gateway |= other.is_gateway;
        self.shared_mac |= other.shared_mac;
        if other.rtt_icmp {
            if self.rtt_icmp {
                self.rtt_ms = min_opt(self.rtt_ms, other.rtt_ms);
            } else {
                self.rtt_ms = other.rtt_ms;
                self.rtt_icmp = true;
            }
        } else if !self.rtt_icmp {
            self.rtt_ms = min_opt(self.rtt_ms, other.rtt_ms);
        }
        if let Some(t) = other.ttl {
            self.ttl = Some(self.ttl.map_or(t, |cur| cur.max(t)));
        }
        for src in [
            NameSource::Nbns,
            NameSource::NbnsGroup,
            NameSource::Mdns,
            NameSource::Dns,
            NameSource::Ssdp,
        ] {
            if let Some(n) = other.names.get(src) {
                self.merge_name(src, n);
            }
        }
        for p in &other.ports {
            self.merge_port_info(*p);
        }
        for h in &other.http {
            self.merge_http(h.clone());
        }
        if let Some(u) = &other.upnp {
            self.merge_upnp(u);
        }
        self.merge_mdns_services(&other.mdns_services);
        // The kind is recomputed by the caller; keep the more specific one.
        if self.kind == DeviceKind::Unknown
            || (other.kind != DeviceKind::Unknown && other.kind < self.kind)
        {
            self.kind = other.kind;
        }
    }

    /// Merges a stored [`PortInfo`] without touching liveness twice.
    fn merge_port_info(&mut self, p: PortInfo) {
        self.merge_port(p.port, p.state, p.rtt_ms);
    }

    /// The name to show and its source (SPEC.md §2.3): `custom` > NBSTAT >
    /// mDNS (`.local` stripped) > DNS PTR (trailing dot and `dns_suffix`
    /// stripped) > SSDP friendlyName. The custom name is sanitized too.
    pub fn best_name(
        &self,
        custom: Option<&str>,
        dns_suffix: Option<&str>,
    ) -> Option<(String, NameSource)> {
        if let Some(c) = custom.and_then(|c| sanitize_opt(c, MAX_NAME_CHARS)) {
            return Some((c, NameSource::Custom));
        }
        if let Some(n) = &self.names.nbns {
            return Some((n.clone(), NameSource::Nbns));
        }
        if let Some(n) = &self.names.mdns {
            let n = n.trim_end_matches('.');
            let n = strip_suffix_ci(n, ".local").unwrap_or(n);
            if !n.is_empty() {
                return Some((n.to_string(), NameSource::Mdns));
            }
        }
        if let Some(n) = &self.names.dns {
            let n = n.trim_end_matches('.');
            let short = dns_suffix
                .map(|s| s.trim_matches('.'))
                .filter(|s| !s.is_empty())
                .and_then(|s| {
                    let head = strip_suffix_ci(n, s)?;
                    head.strip_suffix('.')
                })
                .filter(|h| !h.is_empty())
                .unwrap_or(n);
            if !short.is_empty() {
                return Some((short.to_string(), NameSource::Dns));
            }
        }
        if let Some(n) = &self.names.ssdp {
            return Some((n.clone(), NameSource::Ssdp));
        }
        None
    }

    /// The name to show ([`Host::best_name`] without a DNS suffix).
    pub fn display_name(&self, custom: Option<&str>) -> Option<String> {
        self.best_name(custom, None).map(|(n, _)| n)
    }
}

/// `s` without a case-insensitive ASCII `suffix`.
fn strip_suffix_ci<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    let cut = s.len().checked_sub(suffix.len())?;
    let tail = s.get(cut..)?;
    tail.eq_ignore_ascii_case(suffix)
        .then(|| s.get(..cut))
        .flatten()
}

/// Sets [`Host::shared_mac`] on every host whose MAC is also the MAC of
/// another host in `hosts` (and clears it on the others); returns how many
/// hosts share a MAC.
pub fn mark_shared_macs(hosts: &mut [Host]) -> usize {
    let mut counts: HashMap<Mac, u32> = HashMap::new();
    for h in hosts.iter() {
        if let Some(m) = h.mac {
            *counts.entry(m).or_default() += 1;
        }
    }
    let mut shared = 0;
    for h in hosts.iter_mut() {
        h.shared_mac = h.mac.and_then(|m| counts.get(&m)).is_some_and(|&c| c > 1);
        shared += usize::from(h.shared_mac);
    }
    shared
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synth::Rng;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, last)
    }

    const MAC_A: Mac = Mac([0x02, 0, 0, 0, 0, 0x0A]);
    const MAC_B: Mac = Mac([0x02, 0, 0, 0, 0, 0x0B]);

    /// One piece of evidence for the property test.
    #[derive(Clone, Debug)]
    enum Ev {
        Echo(f32, u8),
        Neighbor(Option<Mac>, bool),
        Mac(Mac, MacSource),
        Name(NameSource, &'static str),
        Port(u16, PortState, Option<f32>),
        Http(HttpInfo),
        Upnp(UpnpInfo),
        Services(Vec<&'static str>),
        Udp,
        State(HostState),
        Gateway,
    }

    fn apply(h: &mut Host, e: &Ev) {
        match e {
            Ev::Echo(r, t) => h.merge_echo(*r, Some(*t)),
            Ev::Neighbor(m, r) => h.merge_neighbor(*m, *r),
            Ev::Mac(m, s) => h.set_mac(*m, *s),
            Ev::Name(s, v) => h.merge_name(*s, v),
            Ev::Port(p, s, r) => h.merge_port(*p, *s, *r),
            Ev::Http(i) => h.merge_http(i.clone()),
            Ev::Upnp(u) => h.merge_upnp(u),
            Ev::Services(s) => h.merge_mdns_services(s),
            Ev::Udp => h.merge_udp_alive(),
            Ev::State(s) => h.merge_state(*s),
            Ev::Gateway => h.mark_gateway(),
        }
    }

    fn http(port: u16, status: u16, title: Option<&str>) -> HttpInfo {
        HttpInfo {
            port,
            tls: port == 443,
            status,
            title: title.map(str::to_string),
            server: Some("lighttpd".into()),
        }
    }

    fn evidence_pool() -> Vec<Ev> {
        vec![
            Ev::Echo(3.5, 64),
            Ev::Echo(1.25, 64),
            Ev::Echo(f32::NAN, 63),
            Ev::Neighbor(Some(MAC_B), false),
            Ev::Neighbor(Some(MAC_A), true),
            Ev::Mac(Mac([0x02, 0, 0, 0, 0, 0x01]), MacSource::Nbstat),
            Ev::Mac(Mac::ZERO, MacSource::Arp),
            Ev::Name(NameSource::Nbns, "OFFICE-PC"),
            Ev::Name(NameSource::Nbns, "ALT-NAME"),
            Ev::Name(NameSource::Mdns, "office.local"),
            Ev::Name(NameSource::Dns, "office.home.lan."),
            Ev::Name(NameSource::Dns, "\u{200B}"),
            Ev::Name(NameSource::NbnsGroup, "WORKGROUP"),
            Ev::Port(80, PortState::Filtered, None),
            Ev::Port(80, PortState::Open, Some(2.0)),
            Ev::Port(80, PortState::Open, Some(1.5)),
            Ev::Port(22, PortState::Closed, Some(0.8)),
            Ev::Port(3389, PortState::Unreachable, Some(5.0)),
            Ev::Port(3389, PortState::Filtered, None),
            Ev::Http(http(80, 200, None)),
            Ev::Http(http(80, 200, Some("Admin \u{202E}panel"))),
            Ev::Http(http(80, 301, Some("Moved"))),
            Ev::Http(http(443, 200, Some("Secure"))),
            Ev::Upnp(UpnpInfo {
                friendly_name: Some("Office box".into()),
                manufacturer: Some("Example".into()),
                ..Default::default()
            }),
            Ev::Upnp(UpnpInfo {
                model_name: Some("X1".into()),
                manufacturer: Some("Another".into()),
                ..Default::default()
            }),
            Ev::Services(vec!["_smb._tcp.local.", "_IPP._tcp"]),
            Ev::Services(vec!["_http._tcp", "_smb._tcp"]),
            Ev::Udp,
            Ev::State(HostState::Unconfirmed),
            Ev::Gateway,
        ]
    }

    #[test]
    fn merge_is_order_independent() {
        let pool = evidence_pool();
        let mut rng = Rng::new(42);
        for round in 0..400 {
            // A random subset, applied in two random orders.
            let subset: Vec<&Ev> = pool
                .iter()
                .filter(|_| round == 0 || rng.chance(0.6))
                .collect();
            let mut a = Host::new(ip(10));
            for e in &subset {
                apply(&mut a, e);
            }
            let mut order = subset.clone();
            for i in (1..order.len()).rev() {
                let j = rng.below(i as u64 + 1) as usize;
                order.swap(i, j);
            }
            let mut b = Host::new(ip(10));
            for e in &order {
                apply(&mut b, e);
            }
            assert_eq!(a, b, "round {round}");
            // Applying everything twice changes nothing (idempotent).
            let mut c = b.clone();
            for e in &order {
                apply(&mut c, e);
            }
            assert_eq!(b, c, "round {round}");
            // Merging two halves gives the same as all at once.
            let (left, right) = order.split_at(order.len() / 2);
            let mut l = Host::new(ip(10));
            left.iter().for_each(|e| apply(&mut l, e));
            let mut r = Host::new(ip(10));
            right.iter().for_each(|e| apply(&mut r, e));
            l.merge_host(&r);
            assert_eq!(l, a, "round {round}");
        }
    }

    #[test]
    fn merged_values() {
        let mut h = Host::new(ip(10));
        for e in &evidence_pool() {
            apply(&mut h, e);
        }
        assert_eq!(h.state, HostState::Alive);
        assert_eq!(h.alive_by.names(), vec!["arp", "icmp", "tcp", "udp"]);
        assert_eq!(h.mac, Some(MAC_A));
        assert!(h.mac_from_arp);
        assert_eq!(h.rtt_ms, Some(1.25));
        assert!(h.rtt_icmp);
        assert_eq!(h.ttl, Some(64));
        assert_eq!(h.names.nbns.as_deref(), Some("ALT-NAME"));
        assert_eq!(h.names.dns.as_deref(), Some("office.home.lan."));
        let ports: Vec<_> = h
            .ports
            .iter()
            .map(|p| (p.port, p.state, p.rtt_ms))
            .collect();
        assert_eq!(
            ports,
            vec![
                (22, PortState::Closed, Some(0.8)),
                (80, PortState::Open, Some(1.5)),
                (3389, PortState::Unreachable, None),
            ]
        );
        assert_eq!(h.open_ports().collect::<Vec<_>>(), vec![80]);
        assert!(h.has_open(80) && !h.has_open(22));
        assert_eq!(h.http.len(), 2);
        assert_eq!(h.http[0].title.as_deref(), Some("Admin panel"));
        assert_eq!(h.http[0].status, 200);
        let u = h.upnp.as_ref().unwrap();
        assert_eq!(u.manufacturer.as_deref(), Some("Another"));
        assert_eq!(u.model_name.as_deref(), Some("X1"));
        assert_eq!(h.names.ssdp.as_deref(), Some("Office box"));
        assert_eq!(
            h.mdns_services,
            vec!["_http._tcp", "_ipp._tcp", "_smb._tcp"]
        );
        assert!(h.has_service("_ipp") && h.has_service("_smb._tcp") && !h.has_service("_ip"));
        assert!(h.is_gateway);
    }

    #[test]
    fn tcp_rtt_until_echo() {
        let mut h = Host::new(ip(3));
        h.merge_port(445, PortState::Closed, Some(4.0));
        h.merge_port(135, PortState::Open, Some(2.5));
        h.merge_port(22, PortState::Filtered, Some(0.1));
        assert_eq!(h.rtt_ms, Some(2.5));
        assert!(!h.rtt_icmp);
        h.merge_echo(9.0, None);
        assert_eq!(h.rtt_ms, Some(9.0));
        h.merge_port(80, PortState::Open, Some(0.5));
        assert_eq!(h.rtt_ms, Some(9.0));
    }

    #[test]
    fn states_and_liveness() {
        let mut h = Host::new(ip(4));
        assert_eq!(h.state, HostState::NoResponse);
        h.merge_state(HostState::OfflineKnown);
        assert_eq!(h.state, HostState::OfflineKnown);
        h.merge_neighbor(Some(MAC_A), false);
        assert_eq!(h.state, HostState::Unconfirmed);
        assert!(h.alive_by.is_empty());
        h.merge_port(80, PortState::Unreachable, None);
        h.merge_port(81, PortState::Filtered, None);
        assert_eq!(h.state, HostState::Unconfirmed);
        h.merge_state(HostState::NoResponse);
        assert_eq!(h.state, HostState::Unconfirmed);
        h.mark_self();
        assert_eq!(h.state, HostState::Alive);
        assert!(h.alive_by.contains(AliveBy::SELF));
        h.merge_state(HostState::OfflineKnown);
        assert_eq!(h.state, HostState::Alive);
    }

    #[test]
    fn mac_priority() {
        let mut h = Host::new(ip(5));
        h.set_mac(MAC_B, MacSource::Nbstat);
        assert_eq!(h.mac, Some(MAC_B));
        h.set_mac(Mac::BROADCAST, MacSource::Arp);
        h.set_mac(Mac([0x01, 0, 0x5E, 0, 0, 1]), MacSource::Arp);
        assert_eq!(h.mac, Some(MAC_B));
        h.set_mac(Mac([0x02, 0, 0, 0, 0, 0xFF]), MacSource::Arp);
        assert_eq!(h.mac, Some(Mac([0x02, 0, 0, 0, 0, 0xFF])));
        h.set_mac(MAC_A, MacSource::Nbstat);
        assert_eq!(h.mac, Some(Mac([0x02, 0, 0, 0, 0, 0xFF])));
    }

    #[test]
    fn display_name_priority() {
        let mut h = Host::new(ip(6));
        assert_eq!(h.display_name(None), None);
        h.merge_upnp(&UpnpInfo {
            friendly_name: Some("Living room".into()),
            ..Default::default()
        });
        assert_eq!(
            h.best_name(None, None),
            Some(("Living room".into(), NameSource::Ssdp))
        );
        h.merge_name(NameSource::Dns, "tv.Home.Lan.");
        assert_eq!(
            h.best_name(None, Some("home.lan")),
            Some(("tv".into(), NameSource::Dns))
        );
        assert_eq!(
            h.best_name(None, Some(".home.lan.")),
            Some(("tv".into(), NameSource::Dns))
        );
        assert_eq!(
            h.best_name(None, Some("other.lan")),
            Some(("tv.Home.Lan".into(), NameSource::Dns))
        );
        assert_eq!(h.display_name(None).as_deref(), Some("tv.Home.Lan"));
        // A suffix equal to the whole name does not empty it.
        assert_eq!(
            h.best_name(None, Some("tv.home.lan")),
            Some(("tv.Home.Lan".into(), NameSource::Dns))
        );
        h.merge_name(NameSource::Mdns, "Living-Room.LOCAL.");
        assert_eq!(
            h.best_name(None, None),
            Some(("Living-Room".into(), NameSource::Mdns))
        );
        h.merge_name(NameSource::NbnsGroup, "WORKGROUP");
        assert_eq!(h.display_name(None).as_deref(), Some("Living-Room"));
        h.merge_name(NameSource::Nbns, "TVBOX");
        assert_eq!(
            h.best_name(None, None),
            Some(("TVBOX".into(), NameSource::Nbns))
        );
        assert_eq!(
            h.best_name(Some(" My \u{202E}TV "), None),
            Some(("My TV".into(), NameSource::Custom))
        );
        assert_eq!(h.display_name(Some("\u{200B}")).as_deref(), Some("TVBOX"));
        h.merge_name(NameSource::Custom, "ignored");
        assert_eq!(h.names.nbns.as_deref(), Some("TVBOX"));
    }

    #[test]
    fn mdns_names_only_local_is_skipped() {
        let mut h = Host::new(ip(7));
        h.merge_name(NameSource::Mdns, ".local");
        h.merge_name(NameSource::Dns, "x.");
        assert_eq!(h.best_name(None, None), Some(("x".into(), NameSource::Dns)));
    }

    #[test]
    fn sanitized_at_merge() {
        let mut h = Host::new(ip(8));
        h.merge_name(NameSource::Nbns, "EVIL\u{202E}gpj.exe\u{0}");
        assert_eq!(h.names.nbns.as_deref(), Some("EVILgpj.exe"));
        let long = "x".repeat(500);
        h.merge_name(NameSource::Dns, &long);
        assert_eq!(
            h.names.dns.as_ref().unwrap().chars().count(),
            MAX_NAME_CHARS
        );
        h.merge_http(HttpInfo {
            port: 80,
            tls: false,
            status: 200,
            title: Some(long.clone()),
            server: Some("\u{1B}[2J".into()),
        });
        assert_eq!(
            h.http[0].title.as_ref().unwrap().chars().count(),
            MAX_TITLE_CHARS
        );
        assert_eq!(h.http[0].server.as_deref(), Some("[2J"));
        h.merge_mdns_services(["bad service", "", "_A._tcp.local", "_a._tcp"]);
        assert_eq!(h.mdns_services, vec!["_a._tcp"]);
        let many: Vec<String> = (0..40).map(|i| format!("_s{i:02}._tcp")).collect();
        h.merge_mdns_services(&many);
        assert_eq!(h.mdns_services.len(), MAX_MDNS_SERVICES);
        assert_eq!(h.mdns_services[0], "_a._tcp");
    }

    #[test]
    fn shared_macs() {
        let mut hosts: Vec<Host> = (1..=4).map(|i| Host::new(ip(i))).collect();
        hosts[0].merge_neighbor(Some(MAC_A), true);
        hosts[1].merge_neighbor(Some(MAC_A), true);
        hosts[2].merge_neighbor(Some(MAC_B), true);
        assert_eq!(mark_shared_macs(&mut hosts), 2);
        assert!(hosts[0].shared_mac && hosts[1].shared_mac);
        assert!(!hosts[2].shared_mac && !hosts[3].shared_mac);
        hosts[1].mac = Some(MAC_B);
        assert_eq!(mark_shared_macs(&mut hosts), 2);
        assert!(!hosts[0].shared_mac && hosts[1].shared_mac && hosts[2].shared_mac);
    }

    #[test]
    fn parsed_replies_merge() {
        use crate::proto::{nbstat, ssdp};
        // A synthetic NBSTAT reply: a host name, a workgroup, a UNIT_ID.
        let mut v = vec![0, 7, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        v.extend_from_slice(&nbstat::request(0)[12..46]);
        v.extend_from_slice(&[0, 0x21, 0, 1, 0, 0, 0, 0]);
        let mut rdata = vec![2u8];
        for (name, flags) in [(b"NAS-7", 0x0400u16), (b"HOMEW", 0x8400)] {
            let mut n = [b' '; 15];
            n[..5].copy_from_slice(name);
            rdata.extend_from_slice(&n);
            rdata.push(0);
            rdata.extend_from_slice(&flags.to_be_bytes());
        }
        rdata.extend_from_slice(&MAC_B.0);
        v.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        v.extend_from_slice(&rdata);
        let reply = nbstat::parse(&v).unwrap();
        let mut h = Host::new(ip(7));
        h.merge_nbstat(&reply);
        assert!(h.alive_by.contains(AliveBy::UDP));
        assert_eq!(h.names.nbns.as_deref(), Some("NAS-7"));
        assert_eq!(h.names.nbns_group.as_deref(), Some("HOMEW"));
        assert_eq!((h.mac, h.mac_from_arp), (Some(MAC_B), false));
        // ARP still wins over the UNIT_ID.
        h.merge_neighbor(Some(MAC_A), true);
        h.merge_nbstat(&reply);
        assert_eq!((h.mac, h.mac_from_arp), (Some(MAC_A), true));

        let desc = ssdp::parse_description(
            b"<root><device><friendlyName>Living\xE2\x80\xAE TV</friendlyName>\
              <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType></device></root>",
        );
        h.merge_upnp(&UpnpInfo::from(desc));
        assert_eq!(h.names.ssdp.as_deref(), Some("Living TV"), "sanitized");
        assert!(h.upnp.as_ref().unwrap().device_type.is_some());
    }

    #[test]
    fn serde_round_trip() {
        let mut h = Host::new(ip(9));
        for e in &evidence_pool() {
            apply(&mut h, e);
        }
        let json = serde_json::to_string(&h).unwrap();
        assert!(json.contains("\"mac\":\"02:00:00:00:00:0A\""), "{json}");
        let back: Host = serde_json::from_str(&json).unwrap();
        assert_eq!(back, h);
        let minimal: Host = serde_json::from_str(r#"{"ip":"192.0.2.1"}"#).unwrap();
        assert_eq!(minimal, Host::new(ip(1)));
        assert_eq!(serde_json::to_string(&DeviceKind::Nas).unwrap(), "\"nas\"");
        for k in DeviceKind::ALL {
            assert_eq!(
                serde_json::to_string(&k).unwrap(),
                format!("\"{}\"", k.as_str())
            );
        }
    }
}
