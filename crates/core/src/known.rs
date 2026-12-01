//! Remembered networks and devices (SPEC.md §5).
//!
//! Pure logic: the engine reads and writes `known.json`; this module only
//! turns JSON into a [`KnownStore`] and back ([`KnownStore::from_json`],
//! [`KnownStore::to_json`]), matches scan results into it and applies the
//! user's edits.
//!
//! * **Network identity** ([`NetworkIdentity::id`]): gateway MAC + subnet
//!   (`gw=AA:BB:CC:DD:EE:FF|192.168.77.0/24`); else gateway IP + subnet +
//!   DNS suffix (`gwip=192.168.77.1|192.168.77.0/24|home.lan`); else the
//!   subnet only (`net=192.168.77.0/24`, weak). The same gateway MAC with
//!   another subnet is the same network (its subnet is updated); another
//!   gateway MAC on the same subnet is a new network. A weak entry is
//!   upgraded in place when the gateway MAC becomes known.
//! * **Device key** ([`DeviceKey::for_host`]): the MAC (locally
//!   administered ones included); a MAC shared by several IPs gives
//!   `MacIp`; no MAC gives `Ip`.
//! * **New devices** ([`KnownStore::record_scan`]): the first completed
//!   scan of a network is the baseline (everything acknowledged); a device
//!   first seen later stays new until [`KnownStore::mark_known`] /
//!   [`KnownStore::mark_all_known`].
//! * **Caps:** at most [`MAX_NETWORKS`] networks (the least recently
//!   scanned one is dropped), [`MAX_DEVICES`] devices per network (the
//!   oldest `last_seen` is pruned first, but devices without a custom name
//!   go before named ones) and [`MAX_IPS`] IPs per device (most recent
//!   first).
//! * **Two writers** (the GUI and `lanring-cli --remember`): before
//!   writing, the engine re-reads the file and calls
//!   [`KnownStore::merge_from_disk`]; scan data merges by maxima and
//!   unions, a custom name or label found on disk wins over the one this
//!   process loaded earlier (another writer may have renamed it), and the
//!   user's edits made in this process since the last write (kept in
//!   memory, not serialized) are replayed on top, so a forget or a cleared
//!   name is not undone by the older copy on disk. Devices a scan here
//!   re-keyed (IP-only → MAC, MAC ↔ shared MAC) are re-keyed in the disk
//!   copy too, so no stale duplicate comes back.
//!   After a successful write the engine calls
//!   [`KnownStore::clear_pending`].
//! * **Versions:** [`STORE_VERSION`] is 1. [`migrate`] upgrades older JSON
//!   (version 0 = the M0 prototype layout without `version`, see
//!   [`migrate`]); a newer version is refused ([`LoadError::TooNew`]) so an
//!   older LanRing never overwrites it. [`KnownStore::sanitize`] enforces
//!   every invariant after loading; a single malformed network or device
//!   is skipped instead of failing the whole file.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::host::{DeviceKind, Host, HostState, ser};
use crate::text::sanitize_opt;
use crate::{Ipv4Net, Mac};

/// The current store format.
pub const STORE_VERSION: u32 = 1;
/// Most networks kept.
pub const MAX_NETWORKS: usize = 64;
/// Most devices kept per network.
pub const MAX_DEVICES: usize = 4096;
/// Most IPs remembered per device.
pub const MAX_IPS: usize = 4;
/// Longest custom name, last name or label (characters).
pub const MAX_NAME_CHARS: usize = 64;

/// How a remembered device is identified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DeviceKey {
    /// By MAC (the usual case).
    Mac(Mac),
    /// A MAC shared by several IPs (repeater MAC-NAT, proxy ARP): MAC + IP.
    MacIp(Mac, Ipv4Addr),
    /// No MAC known (routed scans): by IP.
    Ip(Ipv4Addr),
}

impl DeviceKey {
    /// The key of a scanned host.
    pub fn for_host(host: &Host) -> DeviceKey {
        match host.mac {
            Some(m) if host.shared_mac => DeviceKey::MacIp(m, host.ip),
            Some(m) => DeviceKey::Mac(m),
            None => DeviceKey::Ip(host.ip),
        }
    }

    /// The MAC in the key, if any.
    pub fn mac(&self) -> Option<Mac> {
        match *self {
            DeviceKey::Mac(m) | DeviceKey::MacIp(m, _) => Some(m),
            DeviceKey::Ip(_) => None,
        }
    }
}

impl fmt::Display for DeviceKey {
    /// `mac:AA:BB:CC:DD:EE:FF`, `macip:AA:BB:CC:DD:EE:FF@192.0.2.7` or
    /// `ip:192.0.2.7`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeviceKey::Mac(m) => write!(f, "mac:{m}"),
            DeviceKey::MacIp(m, ip) => write!(f, "macip:{m}@{ip}"),
            DeviceKey::Ip(ip) => write!(f, "ip:{ip}"),
        }
    }
}

/// Why a string is not a [`DeviceKey`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseKeyError;

impl fmt::Display for ParseKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a device key (mac:…, macip:…@…, ip:…)")
    }
}

impl std::error::Error for ParseKeyError {}

impl FromStr for DeviceKey {
    type Err = ParseKeyError;

    fn from_str(s: &str) -> Result<DeviceKey, ParseKeyError> {
        let (kind, rest) = s.split_once(':').ok_or(ParseKeyError)?;
        match kind {
            "mac" => rest.parse().map(DeviceKey::Mac).map_err(|_| ParseKeyError),
            "macip" => {
                let (m, ip) = rest.split_once('@').ok_or(ParseKeyError)?;
                Ok(DeviceKey::MacIp(
                    m.parse().map_err(|_| ParseKeyError)?,
                    ip.parse().map_err(|_| ParseKeyError)?,
                ))
            }
            "ip" => rest.parse().map(DeviceKey::Ip).map_err(|_| ParseKeyError),
            _ => Err(ParseKeyError),
        }
    }
}

impl Serialize for DeviceKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for DeviceKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<DeviceKey, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Reads a device kind; an unknown name (from a newer LanRing) becomes
/// `Unknown` instead of an error.
fn lenient_kind<'de, D: Deserializer<'de>>(d: D) -> Result<DeviceKind, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(serde_json::from_value(v).unwrap_or_default())
}

/// One remembered device (SPEC.md §5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownDevice {
    /// Identity.
    pub key: DeviceKey,
    /// The MAC (also in the key unless `Ip`).
    #[serde(with = "ser::opt_mac", default)]
    pub mac: Option<Mac>,
    /// Where it was seen last.
    pub last_ip: Ipv4Addr,
    /// Recent IPs, most recent first, ≤ [`MAX_IPS`].
    #[serde(default)]
    pub ips: Vec<Ipv4Addr>,
    /// The user's name for it.
    #[serde(default)]
    pub custom_name: Option<String>,
    /// The display name from the last scan that had one.
    #[serde(default)]
    pub last_name: Option<String>,
    /// The kind from the last scan that knew it.
    #[serde(default, deserialize_with = "lenient_kind")]
    pub kind: DeviceKind,
    /// Unix seconds.
    #[serde(default)]
    pub first_seen: i64,
    /// Unix seconds.
    #[serde(default)]
    pub last_seen: i64,
    /// Scans that saw it.
    #[serde(default)]
    pub seen_count: u32,
    /// Not "new" any more.
    #[serde(default)]
    pub acknowledged: bool,
    /// Discovery only: no UDP/TCP/HTTP probes.
    #[serde(default)]
    pub no_probe: bool,
}

/// One remembered network (SPEC.md §5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownNetwork {
    /// Identity string ([`NetworkIdentity::id`]).
    #[serde(default)]
    pub id: String,
    /// The user's label.
    #[serde(default)]
    pub label: Option<String>,
    /// The subnet.
    #[serde(with = "ser::net")]
    pub subnet: Ipv4Net,
    /// The gateway's IP.
    #[serde(default)]
    pub gateway_ip: Option<Ipv4Addr>,
    /// The gateway's MAC.
    #[serde(with = "ser::opt_mac", default)]
    pub gateway_mac: Option<Mac>,
    /// Unix seconds.
    #[serde(default)]
    pub first_seen: i64,
    /// Unix seconds of the last completed scan.
    #[serde(default)]
    pub last_scan: i64,
    /// Completed scans.
    #[serde(default)]
    pub scans: u32,
    /// Devices, sorted by key.
    #[serde(default)]
    pub devices: Vec<KnownDevice>,
}

/// An edit made in this process, replayed by
/// [`KnownStore::merge_from_disk`]. "Mark all known" is journaled as one
/// `MarkKnown` per device it acknowledged, so devices another writer added
/// meanwhile stay new. `Forget` and `ForgetNetwork` are not replayed on the
/// merged store: they filter the disk copy instead, so a device or network
/// that a later scan in this process found again is kept. `Rekey` (a scan
/// moved a device to another key) is not replayed either: it maps the disk
/// copy's record under the old key onto the new one, so the old record
/// does not come back as a duplicate.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Edit {
    MarkKnown(String, DeviceKey),
    Rekey(String, DeviceKey, DeviceKey),
    Forget(String, DeviceKey),
    ForgetNetwork(String),
    Rename(String, DeviceKey, Option<String>),
    NoProbe(String, DeviceKey, bool),
    Label(String, Option<String>),
}

/// All remembered networks (`known.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownStore {
    /// Format version ([`STORE_VERSION`]).
    pub version: u32,
    /// Networks, ≤ [`MAX_NETWORKS`].
    #[serde(default)]
    pub networks: Vec<KnownNetwork>,
    #[serde(skip)]
    pending: Vec<Edit>,
}

impl Default for KnownStore {
    fn default() -> KnownStore {
        KnownStore::new()
    }
}

/// What identifies the network a scan ran on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkIdentity {
    /// The on-link subnet (or the scanned range for routed scans).
    pub subnet: Ipv4Net,
    /// The default gateway's IP.
    pub gateway_ip: Option<Ipv4Addr>,
    /// The default gateway's MAC (from the neighbor table).
    pub gateway_mac: Option<Mac>,
    /// The adapter's DNS suffix.
    pub dns_suffix: Option<String>,
}

impl NetworkIdentity {
    /// The identity string (see the module docs).
    pub fn id(&self) -> String {
        let subnet = self.subnet;
        if let Some(m) = self.gateway_mac.filter(|m| m.is_device()) {
            return format!("gw={m}|{subnet}");
        }
        if let Some(ip) = self.gateway_ip {
            let suffix = self
                .dns_suffix
                .as_deref()
                .and_then(|s| sanitize_opt(s, MAX_NAME_CHARS))
                .map(|s| s.trim_matches('.').to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            return match suffix {
                Some(s) => format!("gwip={ip}|{subnet}|{s}"),
                None => format!("gwip={ip}|{subnet}"),
            };
        }
        format!("net={subnet}")
    }
}

/// What [`KnownStore::record_scan`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanOutcome {
    /// The network's id after the scan.
    pub network_id: String,
    /// This was the network's first scan (everything acknowledged).
    pub baseline: bool,
    /// Devices created by this scan that are not acknowledged.
    pub new_devices: Vec<DeviceKey>,
    /// Devices updated or created.
    pub seen: usize,
}

/// Why `known.json` could not be loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadError {
    /// Not JSON at all (the file is renamed to `.bad-<ts>`).
    Syntax(String),
    /// Written by a newer LanRing: leave the file alone.
    TooNew(u32),
    /// JSON, but not a store.
    Invalid(String),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::Syntax(e) => write!(f, "known.json is not valid JSON: {e}"),
            LoadError::TooNew(v) => write!(
                f,
                "known.json has version {v}, newer than this LanRing ({STORE_VERSION})"
            ),
            LoadError::Invalid(e) => write!(f, "known.json is not a device store: {e}"),
        }
    }
}

impl std::error::Error for LoadError {}

fn clean_name(s: Option<&str>) -> Option<String> {
    s.and_then(|s| sanitize_opt(s, MAX_NAME_CHARS))
}

/// Puts `ip` first in a most-recent-first list of at most [`MAX_IPS`].
fn push_ip(ips: &mut Vec<Ipv4Addr>, ip: Ipv4Addr) {
    ips.retain(|&x| x != ip);
    ips.insert(0, ip);
    ips.truncate(MAX_IPS);
}

/// Upgrades store JSON of an older version to [`STORE_VERSION`].
///
/// Version 0 (no `version` field) is the M0 prototype layout: devices are
/// `{mac?, ip, name?, last_name?, kind?, first_seen?, last_seen?,
/// seen_count?}` without `key`, `last_ip`, `ips` or the flags. They become
/// `Mac` (or `Ip` without a MAC) devices, `name` becomes `custom_name`,
/// and every device is acknowledged; each network counts at least one
/// scan. Values that are not objects are left for the deserializer to
/// skip.
pub fn migrate(mut v: Value) -> Result<Value, LoadError> {
    let Some(obj) = v.as_object_mut() else {
        return Err(LoadError::Invalid("not an object".into()));
    };
    let version = match obj.get("version") {
        None | Some(Value::Null) => 0,
        Some(x) => x
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| LoadError::Invalid("bad version".into()))?,
    };
    if version > STORE_VERSION {
        return Err(LoadError::TooNew(version));
    }
    if version == 0
        && let Some(Value::Array(nets)) = obj.get_mut("networks")
    {
        for net in nets.iter_mut().filter_map(Value::as_object_mut) {
            let scans = net.get("scans").and_then(Value::as_u64).unwrap_or(0).max(1);
            net.insert("scans".into(), scans.into());
            if let Some(Value::Array(devs)) = net.get_mut("devices") {
                for d in devs.iter_mut().filter_map(Value::as_object_mut) {
                    let mac = d.get("mac").and_then(Value::as_str).map(str::to_string);
                    let ip = d.get("ip").and_then(Value::as_str).map(str::to_string);
                    let key = match (&mac, &ip) {
                        (Some(m), _) => match m.parse::<Mac>() {
                            Ok(m) => Some(format!("{}", DeviceKey::Mac(m))),
                            Err(_) => None,
                        },
                        (None, Some(ip)) => Some(format!("ip:{ip}")),
                        (None, None) => None,
                    };
                    if let Some(k) = key {
                        d.insert("key".into(), k.into());
                    }
                    if let Some(ip) = ip {
                        d.insert("last_ip".into(), ip.clone().into());
                        d.insert("ips".into(), Value::Array(vec![ip.into()]));
                    }
                    if let Some(name) = d.remove("name") {
                        d.insert("custom_name".into(), name);
                    }
                    d.remove("ip");
                    d.insert("acknowledged".into(), true.into());
                    let seen = d.get("seen_count").and_then(Value::as_u64).unwrap_or(1);
                    d.insert("seen_count".into(), seen.into());
                }
            }
        }
    }
    obj.insert("version".into(), STORE_VERSION.into());
    Ok(v)
}

/// Combines two records of one device: maxima and unions; the newer one
/// (by `last_seen`, `a` on a tie) gives IP, name, kind and MAC; user
/// fields prefer `a`.
fn merge_device(a: &mut KnownDevice, b: KnownDevice) {
    let b_newer = b.last_seen > a.last_seen;
    let mut ips = if b_newer {
        b.ips.clone()
    } else {
        a.ips.clone()
    };
    for ip in if b_newer { &a.ips } else { &b.ips } {
        if !ips.contains(ip) {
            ips.push(*ip);
        }
    }
    ips.truncate(MAX_IPS);
    a.ips = ips;
    if b_newer {
        a.last_ip = b.last_ip;
        a.last_name = b.last_name.or(a.last_name.take());
        if b.kind != DeviceKind::Unknown {
            a.kind = b.kind;
        }
        a.mac = b.mac.or(a.mac);
    } else {
        a.last_name = a.last_name.take().or(b.last_name);
        if a.kind == DeviceKind::Unknown {
            a.kind = b.kind;
        }
        a.mac = a.mac.or(b.mac);
    }
    a.first_seen = a.first_seen.min(b.first_seen);
    a.last_seen = a.last_seen.max(b.last_seen);
    a.seen_count = a.seen_count.max(b.seen_count);
    a.custom_name = a.custom_name.take().or(b.custom_name);
    a.acknowledged |= b.acknowledged;
    a.no_probe |= b.no_probe;
}

impl KnownNetwork {
    /// An empty network for an identity.
    pub fn new(ident: &NetworkIdentity, now: i64) -> KnownNetwork {
        KnownNetwork {
            id: ident.id(),
            label: None,
            subnet: ident.subnet,
            gateway_ip: ident.gateway_ip,
            gateway_mac: ident.gateway_mac.filter(|m| m.is_device()),
            first_seen: now,
            last_scan: now,
            scans: 0,
            devices: Vec::new(),
        }
    }

    fn index(&self, key: &DeviceKey) -> Result<usize, usize> {
        self.devices.binary_search_by(|d| d.key.cmp(key))
    }

    /// The device with this key.
    pub fn device(&self, key: &DeviceKey) -> Option<&KnownDevice> {
        self.index(key).ok().and_then(|i| self.devices.get(i))
    }

    fn device_mut(&mut self, key: &DeviceKey) -> Option<&mut KnownDevice> {
        let i = self.index(key).ok()?;
        self.devices.get_mut(i)
    }

    /// The key of the stored device a host matches (see
    /// [`KnownStore::record_scan`]), if any.
    pub fn match_key(&self, host: &Host) -> Option<DeviceKey> {
        let key = DeviceKey::for_host(host);
        if self.device(&key).is_some() {
            return Some(key);
        }
        let fallbacks: [Option<DeviceKey>; 2] = match key {
            DeviceKey::Mac(m) => [
                Some(DeviceKey::MacIp(m, host.ip)),
                Some(DeviceKey::Ip(host.ip)),
            ],
            DeviceKey::MacIp(m, ip) => [Some(DeviceKey::Mac(m)), Some(DeviceKey::Ip(ip))],
            DeviceKey::Ip(_) => [None, None],
        };
        fallbacks.into_iter().flatten().find(|k| {
            self.device(k).is_some_and(|d| match k {
                // A device known by its MAC only matches a shared-MAC host
                // at the IP it was last seen on.
                DeviceKey::Mac(_) => d.last_ip == host.ip,
                // An IP-only device matches only when it never had a MAC.
                DeviceKey::Ip(_) => d.mac.is_none(),
                DeviceKey::MacIp(..) => true,
            })
        })
    }

    /// The stored device for a scanned host.
    pub fn find_host(&self, host: &Host) -> Option<&KnownDevice> {
        self.match_key(host).and_then(|k| self.device(&k))
    }

    /// Whether a scanned host is a new (unacknowledged) device. A device not
    /// in the store at all is new unless the network has no completed scan
    /// yet (it will be part of the baseline).
    pub fn is_new(&self, host: &Host) -> bool {
        match self.find_host(host) {
            Some(d) => !d.acknowledged,
            None => self.scans > 0,
        }
    }

    /// Stored devices that none of the alive `hosts` matches (shown as
    /// `OfflineKnown` at their last IP).
    pub fn offline<'a>(&'a self, hosts: &[Host]) -> Vec<&'a KnownDevice> {
        let seen: Vec<DeviceKey> = hosts
            .iter()
            .filter(|h| h.state == HostState::Alive)
            .filter_map(|h| self.match_key(h))
            .collect();
        self.devices
            .iter()
            .filter(|d| !seen.contains(&d.key))
            .collect()
    }

    /// Number of devices not acknowledged yet.
    pub fn new_count(&self) -> usize {
        self.devices.iter().filter(|d| !d.acknowledged).count()
    }

    /// Records one alive host seen at `now`; returns its key, whether the
    /// device was created and the key it had before, if it was re-keyed.
    fn record_host(
        &mut self,
        host: &Host,
        now: i64,
        baseline: bool,
        dns_suffix: Option<&str>,
    ) -> (DeviceKey, bool, Option<DeviceKey>) {
        let key = DeviceKey::for_host(host);
        let name = host.best_name(None, dns_suffix).map(|(n, _)| n);
        if let Some(old) = self.match_key(host) {
            let rekeyed = (old != key).then_some(old);
            if old != key {
                // Re-key (an IP-only device got its MAC, a MAC became shared
                // or stopped being shared); merge into an existing record
                // under the new key if there is one.
                if let Ok(i) = self.index(&old) {
                    let mut d = self.devices.remove(i);
                    d.key = key;
                    d.mac = key.mac();
                    match self.index(&key) {
                        Ok(j) => {
                            if let Some(t) = self.devices.get_mut(j) {
                                merge_device(t, d);
                            }
                        }
                        Err(j) => self.devices.insert(j, d),
                    }
                }
            }
            if let Some(d) = self.device_mut(&key) {
                d.mac = host.mac.or(d.mac);
                d.last_ip = host.ip;
                push_ip(&mut d.ips, host.ip);
                if name.is_some() {
                    d.last_name = name;
                }
                if host.kind != DeviceKind::Unknown {
                    d.kind = host.kind;
                }
                d.last_seen = d.last_seen.max(now);
                d.first_seen = d.first_seen.min(now);
                d.seen_count = d.seen_count.saturating_add(1);
            }
            return (key, false, rekeyed);
        }
        let d = KnownDevice {
            key,
            mac: host.mac,
            last_ip: host.ip,
            ips: vec![host.ip],
            custom_name: None,
            last_name: name,
            kind: host.kind,
            first_seen: now,
            last_seen: now,
            seen_count: 1,
            acknowledged: baseline,
            no_probe: false,
        };
        if let Err(i) = self.index(&key) {
            self.devices.insert(i, d);
        }
        (key, true, None)
    }

    /// Drops devices over [`MAX_DEVICES`]: unnamed ones with the oldest
    /// `last_seen` first, then named ones.
    fn prune(&mut self) {
        let over = self.devices.len().saturating_sub(MAX_DEVICES);
        if over == 0 {
            return;
        }
        let mut order: Vec<(bool, i64, DeviceKey)> = self
            .devices
            .iter()
            .map(|d| (d.custom_name.is_some(), d.last_seen, d.key))
            .collect();
        order.sort_unstable();
        let mut drop: Vec<DeviceKey> = order.into_iter().take(over).map(|(_, _, k)| k).collect();
        drop.sort_unstable();
        self.devices.retain(|d| drop.binary_search(&d.key).is_err());
    }

    /// Restores every invariant of one network.
    fn sanitize(&mut self) {
        self.label = clean_name(self.label.as_deref());
        self.gateway_mac = self.gateway_mac.filter(|m| m.is_device());
        if self.id.is_empty() {
            self.id = NetworkIdentity {
                subnet: self.subnet,
                gateway_ip: self.gateway_ip,
                gateway_mac: self.gateway_mac,
                dns_suffix: None,
            }
            .id();
        }
        let mut devices = std::mem::take(&mut self.devices);
        for d in &mut devices {
            d.custom_name = clean_name(d.custom_name.as_deref());
            d.last_name = clean_name(d.last_name.as_deref());
            if let Some(m) = d.key.mac() {
                d.mac = Some(m);
            }
            let mut ips = vec![d.last_ip];
            for ip in &d.ips {
                if !ips.contains(ip) {
                    ips.push(*ip);
                }
            }
            ips.truncate(MAX_IPS);
            d.ips = ips;
            d.first_seen = d.first_seen.min(d.last_seen);
        }
        devices.sort_by_key(|d| d.key);
        let mut out: Vec<KnownDevice> = Vec::with_capacity(devices.len());
        for d in devices {
            match out.last_mut() {
                Some(last) if last.key == d.key => merge_device(last, d),
                _ => out.push(d),
            }
        }
        self.devices = out;
        self.prune();
        if let Some(first) = self.devices.iter().map(|d| d.first_seen).min() {
            self.first_seen = self.first_seen.min(first);
        }
    }

    /// Merges another copy of this network (see
    /// [`KnownStore::merge_from_disk`]). With `from_disk`, `other` is the
    /// copy just re-read from the file: a custom name or label set there
    /// wins over the (older) one in memory, because another writer may
    /// have renamed the device since this process loaded it; this
    /// process's own renames are replayed afterwards from the journal.
    fn merge(&mut self, other: KnownNetwork, from_disk: bool) {
        // The newer identity wins, but never downgrades a known gateway
        // MAC to a weaker id.
        let other_strong = other.gateway_mac.is_some() || self.gateway_mac.is_none();
        let stronger = other.gateway_mac.is_some() && self.gateway_mac.is_none();
        if (other.last_scan > self.last_scan && other_strong) || stronger {
            self.id = other.id;
            self.subnet = other.subnet;
            self.gateway_ip = other.gateway_ip.or(self.gateway_ip);
            self.gateway_mac = other.gateway_mac.or(self.gateway_mac);
        }
        self.label = if from_disk {
            other.label.or(self.label.take())
        } else {
            self.label.take().or(other.label)
        };
        self.first_seen = self.first_seen.min(other.first_seen);
        self.last_scan = self.last_scan.max(other.last_scan);
        self.scans = self.scans.max(other.scans);
        for d in other.devices {
            match self.index(&d.key) {
                Ok(i) => {
                    if let Some(a) = self.devices.get_mut(i) {
                        let disk_name = d.custom_name.clone().filter(|_| from_disk);
                        merge_device(a, d);
                        if disk_name.is_some() {
                            a.custom_name = disk_name;
                        }
                    }
                }
                Err(i) => self.devices.insert(i, d),
            }
        }
        self.prune();
    }
}

impl KnownStore {
    /// An empty store.
    pub fn new() -> KnownStore {
        KnownStore {
            version: STORE_VERSION,
            networks: Vec::new(),
            pending: Vec::new(),
        }
    }

    /// Parses `known.json`: [`migrate`], then each network and device on
    /// its own (malformed ones are skipped), then [`KnownStore::sanitize`].
    pub fn from_json(s: &str) -> Result<KnownStore, LoadError> {
        let v: Value = serde_json::from_str(s).map_err(|e| LoadError::Syntax(e.to_string()))?;
        let mut v = migrate(v)?;
        let mut store = KnownStore::new();
        let nets = match v.get_mut("networks").map(Value::take) {
            Some(Value::Array(nets)) => nets,
            None | Some(Value::Null) => Vec::new(),
            Some(_) => return Err(LoadError::Invalid("networks is not a list".into())),
        };
        for mut net in nets {
            let devices = match net.as_object_mut().and_then(|o| o.remove("devices")) {
                Some(Value::Array(d)) => d,
                _ => Vec::new(),
            };
            let Ok(mut n) = serde_json::from_value::<KnownNetwork>(net) else {
                continue;
            };
            n.devices = devices
                .into_iter()
                .filter_map(|d| serde_json::from_value::<KnownDevice>(d).ok())
                .collect();
            store.networks.push(n);
        }
        store.sanitize();
        Ok(store)
    }

    /// The store as pretty JSON (what the engine writes).
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| String::from("{}"))
    }

    /// Restores every invariant: current version, sanitized names, unique
    /// networks (by id) and devices (by key) with duplicates merged, sorted
    /// devices, `last_ip` first in `ips`, caps.
    pub fn sanitize(&mut self) {
        self.version = STORE_VERSION;
        let nets = std::mem::take(&mut self.networks);
        for mut n in nets {
            n.sanitize();
            match self.networks.iter_mut().find(|x| x.id == n.id) {
                Some(x) => x.merge(n, false),
                None => self.networks.push(n),
            }
        }
        self.cap_networks(None);
    }

    /// Drops the least recently scanned networks over [`MAX_NETWORKS`],
    /// never `keep`.
    fn cap_networks(&mut self, keep: Option<&str>) {
        while self.networks.len() > MAX_NETWORKS {
            let victim = self
                .networks
                .iter()
                .enumerate()
                .filter(|(_, n)| Some(n.id.as_str()) != keep)
                .min_by_key(|(_, n)| (n.last_scan, n.id.clone()))
                .map(|(i, _)| i);
            match victim {
                Some(i) => {
                    self.networks.remove(i);
                }
                None => break,
            }
        }
    }

    /// The network with this id.
    pub fn network(&self, id: &str) -> Option<&KnownNetwork> {
        self.networks.iter().find(|n| n.id == id)
    }

    fn network_mut(&mut self, id: &str) -> Option<&mut KnownNetwork> {
        self.networks.iter_mut().find(|n| n.id == id)
    }

    /// The stored network a scan identity belongs to (see the module
    /// docs), if any.
    pub fn find_network(&self, ident: &NetworkIdentity) -> Option<usize> {
        let id = ident.id();
        if let Some(i) = self.networks.iter().position(|n| n.id == id) {
            return Some(i);
        }
        let latest = |pred: &dyn Fn(&KnownNetwork) -> bool| {
            self.networks
                .iter()
                .enumerate()
                .filter(|(_, n)| pred(n))
                .max_by_key(|(_, n)| n.last_scan)
                .map(|(i, _)| i)
        };
        match ident.gateway_mac.filter(|m| m.is_device()) {
            Some(mac) => latest(&|n| n.gateway_mac == Some(mac)).or_else(|| {
                // Upgrade a weak entry of the same subnet that never knew
                // the gateway MAC.
                latest(&|n| {
                    n.gateway_mac.is_none()
                        && n.subnet == ident.subnet
                        && (n.gateway_ip.is_none()
                            || ident.gateway_ip.is_none()
                            || n.gateway_ip == ident.gateway_ip)
                })
            }),
            None => match ident.gateway_ip {
                Some(gw) => latest(&|n| n.subnet == ident.subnet && n.gateway_ip == Some(gw)),
                None => latest(&|n| n.subnet == ident.subnet),
            },
        }
    }

    /// The network a scan identity belongs to.
    pub fn network_for(&self, ident: &NetworkIdentity) -> Option<&KnownNetwork> {
        self.find_network(ident).and_then(|i| self.networks.get(i))
    }

    /// Matches a completed scan into the store: finds or creates the
    /// network (updating its subnet / gateway), updates every alive host's
    /// device (`last_seen`, `last_ip`, `ips`, `seen_count`, `last_name`,
    /// `kind`) or creates it (acknowledged only on the baseline scan), then
    /// applies the caps. Hosts that are not `Alive` are ignored. Call it
    /// for completed scans only.
    pub fn record_scan(
        &mut self,
        ident: &NetworkIdentity,
        hosts: &[Host],
        now: i64,
    ) -> ScanOutcome {
        let idx = match self.find_network(ident) {
            Some(i) => i,
            None => {
                self.networks.push(KnownNetwork::new(ident, now));
                self.networks.len() - 1
            }
        };
        let mut outcome = ScanOutcome {
            network_id: ident.id(),
            baseline: false,
            new_devices: Vec::new(),
            seen: 0,
        };
        if let Some(net) = self.networks.get_mut(idx) {
            // A stronger or moved identity updates the stored one (and the
            // edits journaled under the old id). A scan that did not learn
            // the gateway MAC keeps the one already stored, so the id is
            // never downgraded from `gw=` to `gwip=` / `net=`.
            net.subnet = ident.subnet;
            if ident.gateway_ip.is_some() {
                net.gateway_ip = ident.gateway_ip;
            }
            if let Some(m) = ident.gateway_mac.filter(|m| m.is_device()) {
                net.gateway_mac = Some(m);
            }
            let id = NetworkIdentity {
                subnet: net.subnet,
                gateway_ip: net.gateway_ip,
                gateway_mac: net.gateway_mac,
                dns_suffix: ident.dns_suffix.clone(),
            }
            .id();
            if net.id != id {
                rename_pending(&mut self.pending, &net.id, &id);
                net.id = id;
            }
            outcome.network_id = net.id.clone();
            let baseline = net.scans == 0;
            outcome.baseline = baseline;
            for h in hosts.iter().filter(|h| h.state == HostState::Alive) {
                let (key, created, rekeyed) =
                    net.record_host(h, now, baseline, ident.dns_suffix.as_deref());
                if let Some(old) = rekeyed {
                    self.pending.push(Edit::Rekey(net.id.clone(), old, key));
                }
                outcome.seen += 1;
                if created && !baseline && !outcome.new_devices.contains(&key) {
                    outcome.new_devices.push(key);
                }
            }
            net.scans = net.scans.saturating_add(1);
            net.last_scan = net.last_scan.max(now);
            net.first_seen = net.first_seen.min(now);
            net.prune();
            outcome.new_devices.retain(|k| net.device(k).is_some());
        }
        let keep = outcome.network_id.clone();
        self.cap_networks(Some(&keep));
        outcome
    }

    fn apply(&mut self, e: &Edit) -> bool {
        match e {
            Edit::MarkKnown(net, key) => self
                .network_mut(net)
                .and_then(|n| n.device_mut(key))
                .map(|d| d.acknowledged = true)
                .is_some(),
            // Applied by the scan itself; only the disk copy is re-keyed.
            Edit::Rekey(..) => false,
            Edit::Forget(net, key) => self
                .network_mut(net)
                .and_then(|n| n.index(key).ok().map(|i| n.devices.remove(i)))
                .is_some(),
            Edit::ForgetNetwork(net) => {
                let before = self.networks.len();
                self.networks.retain(|n| &n.id != net);
                self.networks.len() != before
            }
            Edit::Rename(net, key, name) => self
                .network_mut(net)
                .and_then(|n| n.device_mut(key))
                .map(|d| d.custom_name = name.clone())
                .is_some(),
            Edit::NoProbe(net, key, on) => self
                .network_mut(net)
                .and_then(|n| n.device_mut(key))
                .map(|d| d.no_probe = *on)
                .is_some(),
            Edit::Label(net, label) => self
                .network_mut(net)
                .map(|n| n.label = label.clone())
                .is_some(),
        }
    }

    fn edit(&mut self, e: Edit) -> bool {
        let found = self.apply(&e);
        if found {
            self.pending.push(e);
        }
        found
    }

    /// Acknowledges one device ("Mark as known"); false if not found.
    pub fn mark_known(&mut self, network_id: &str, key: &DeviceKey) -> bool {
        self.edit(Edit::MarkKnown(network_id.into(), *key))
    }

    /// Acknowledges every device of a network ("Mark all known"); returns
    /// how many were new.
    pub fn mark_all_known(&mut self, network_id: &str) -> usize {
        let keys: Vec<DeviceKey> = self.network(network_id).map_or_else(Vec::new, |n| {
            n.devices
                .iter()
                .filter(|d| !d.acknowledged)
                .map(|d| d.key)
                .collect()
        });
        for k in &keys {
            self.edit(Edit::MarkKnown(network_id.into(), *k));
        }
        keys.len()
    }

    /// Removes a device; false if not found.
    pub fn forget(&mut self, network_id: &str, key: &DeviceKey) -> bool {
        self.edit(Edit::Forget(network_id.into(), *key))
    }

    /// Removes a whole network; false if not found.
    pub fn forget_network(&mut self, network_id: &str) -> bool {
        self.edit(Edit::ForgetNetwork(network_id.into()))
    }

    /// Sets or clears (`None` or a blank name) a device's custom name
    /// (sanitized); false if not found.
    pub fn rename(&mut self, network_id: &str, key: &DeviceKey, name: Option<&str>) -> bool {
        self.edit(Edit::Rename(network_id.into(), *key, clean_name(name)))
    }

    /// Sets a device's "Don't probe" flag; false if not found.
    pub fn set_no_probe(&mut self, network_id: &str, key: &DeviceKey, on: bool) -> bool {
        self.edit(Edit::NoProbe(network_id.into(), *key, on))
    }

    /// Sets or clears a network's label (sanitized); false if not found.
    pub fn set_label(&mut self, network_id: &str, label: Option<&str>) -> bool {
        self.edit(Edit::Label(network_id.into(), clean_name(label)))
    }

    /// Whether edits are waiting for the next write.
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Forgets the edit journal (call after a successful write).
    pub fn clear_pending(&mut self) {
        self.pending.clear();
    }

    /// The network of this store that a network read from disk is a copy
    /// of: the same id; else the same gateway MAC; else the same subnet and
    /// gateway IP where one side does not know the gateway MAC (one writer
    /// upgraded a weak identity, the other did not). A subnet-only entry
    /// matches by id only.
    fn disk_match(&self, dn: &KnownNetwork) -> Option<usize> {
        let nets = &self.networks;
        nets.iter()
            .position(|n| n.id == dn.id)
            .or_else(|| {
                let m = dn.gateway_mac?;
                nets.iter().position(|n| n.gateway_mac == Some(m))
            })
            .or_else(|| {
                let gw = dn.gateway_ip?;
                nets.iter().position(|n| {
                    n.subnet == dn.subnet
                        && n.gateway_ip == Some(gw)
                        && (n.gateway_mac.is_none() || dn.gateway_mac.is_none())
                })
            })
    }

    /// Merges the store just re-read from disk into this one before
    /// writing: networks are matched by id, gateway MAC, or subnet and
    /// gateway IP when one side lacks the gateway MAC; devices by key; scan
    /// data by maxima and unions. Devices and networks forgotten in this
    /// process are dropped from the disk copy, then this process's other
    /// pending edits are replayed so they win over it; then
    /// [`KnownStore::sanitize`].
    pub fn merge_from_disk(&mut self, disk: KnownStore) {
        for mut dn in disk.networks {
            if self
                .pending
                .iter()
                .any(|e| matches!(e, Edit::ForgetNetwork(id) if *id == dn.id))
            {
                continue;
            }
            let pos = self.disk_match(&dn);
            let mine = pos.and_then(|i| self.networks.get(i)).map(|n| n.id.clone());
            let pending = &self.pending;
            let ours = |id: &String| *id == dn.id || Some(id) == mine.as_ref();
            // Devices a scan here moved to another key (an IP-only device
            // got its MAC, a MAC became shared or stopped being shared)
            // follow that move in the disk copy instead of coming back as
            // a duplicate under the old key. Journal order handles chains.
            for d in &mut dn.devices {
                for e in pending {
                    if let Edit::Rekey(id, old, new) = e
                        && ours(id)
                        && d.key == *old
                    {
                        d.key = *new;
                        d.mac = new.mac();
                    }
                }
            }
            // Devices forgotten here do not come back from the disk copy.
            dn.devices.retain(|d| {
                !pending
                    .iter()
                    .any(|e| matches!(e, Edit::Forget(id, k) if *k == d.key && ours(id)))
            });
            match pos.and_then(|i| self.networks.get_mut(i)) {
                Some(n) => {
                    let before = n.id.clone();
                    n.merge(dn, true);
                    if n.id != before {
                        let after = n.id.clone();
                        rename_pending(&mut self.pending, &before, &after);
                    }
                }
                None => self.networks.push(dn),
            }
        }
        let pending = std::mem::take(&mut self.pending);
        for e in &pending {
            if !matches!(
                e,
                Edit::Forget(..) | Edit::ForgetNetwork(..) | Edit::Rekey(..)
            ) {
                self.apply(e);
            }
        }
        self.pending = pending;
        self.sanitize();
    }
}

/// Points journaled edits of network `from` at its new id `to` (the
/// identity became stronger or the subnet moved).
fn rename_pending(pending: &mut [Edit], from: &str, to: &str) {
    for e in pending {
        let id = match e {
            Edit::MarkKnown(id, _)
            | Edit::Rekey(id, _, _)
            | Edit::Forget(id, _)
            | Edit::ForgetNetwork(id)
            | Edit::Rename(id, _, _)
            | Edit::NoProbe(id, _, _)
            | Edit::Label(id, _) => id,
        };
        if id == from {
            *id = to.to_string();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::NameSource;

    const GW_MAC: Mac = Mac([0x02, 0, 0, 0, 0, 0x01]);
    const NOW: i64 = 1_795_867_200;
    const DAY: i64 = 86_400;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, last)
    }

    fn mac(n: u8) -> Mac {
        Mac([0x02, 0, 0, 0, 1, n])
    }

    fn net24() -> Ipv4Net {
        "192.0.2.0/24".parse().unwrap()
    }

    fn ident() -> NetworkIdentity {
        NetworkIdentity {
            subnet: net24(),
            gateway_ip: Some(ip(1)),
            gateway_mac: Some(GW_MAC),
            dns_suffix: Some("home.lan".into()),
        }
    }

    fn alive(last: u8, m: Option<Mac>, name: Option<&str>) -> Host {
        let mut h = Host::new(ip(last));
        h.merge_neighbor(m, true);
        if let Some(n) = name {
            h.merge_name(NameSource::Nbns, n);
        }
        h
    }

    #[test]
    fn identity_strings() {
        let mut id = ident();
        assert_eq!(id.id(), "gw=02:00:00:00:00:01|192.0.2.0/24");
        id.gateway_mac = None;
        assert_eq!(id.id(), "gwip=192.0.2.1|192.0.2.0/24|home.lan");
        id.dns_suffix = Some(" .Home.LAN. ".into());
        assert_eq!(id.id(), "gwip=192.0.2.1|192.0.2.0/24|home.lan");
        id.dns_suffix = None;
        assert_eq!(id.id(), "gwip=192.0.2.1|192.0.2.0/24");
        id.gateway_ip = None;
        assert_eq!(id.id(), "net=192.0.2.0/24");
        id.gateway_mac = Some(Mac::ZERO);
        assert_eq!(id.id(), "net=192.0.2.0/24");
    }

    #[test]
    fn network_matching() {
        let mut s = KnownStore::new();
        s.record_scan(&ident(), &[], NOW);
        // Same gateway MAC, another subnet: same network, subnet updated.
        let moved = NetworkIdentity {
            subnet: "198.51.100.0/24".parse().unwrap(),
            ..ident()
        };
        assert_eq!(s.find_network(&moved), Some(0));
        let out = s.record_scan(&moved, &[], NOW + 1);
        assert_eq!(s.networks.len(), 1);
        assert_eq!(out.network_id, "gw=02:00:00:00:00:01|198.51.100.0/24");
        assert_eq!(s.networks[0].subnet, moved.subnet);
        // Another gateway MAC on the same subnet: a new network.
        let other = NetworkIdentity {
            gateway_mac: Some(mac(9)),
            ..moved.clone()
        };
        assert_eq!(s.find_network(&other), None);
        s.record_scan(&other, &[], NOW + 2);
        assert_eq!(s.networks.len(), 2);
        // A weak (no MAC) identity upgrades in place.
        let mut s = KnownStore::new();
        let weak = NetworkIdentity {
            gateway_mac: None,
            ..ident()
        };
        s.record_scan(&weak, &[alive(5, Some(mac(5)), None)], NOW);
        assert_eq!(s.networks[0].id, "gwip=192.0.2.1|192.0.2.0/24|home.lan");
        assert_eq!(s.find_network(&ident()), Some(0));
        s.record_scan(&ident(), &[], NOW + 10);
        assert_eq!(s.networks.len(), 1);
        assert_eq!(s.networks[0].id, ident().id());
        assert_eq!(s.networks[0].gateway_mac, Some(GW_MAC));
        // Without a MAC now, the MAC-identified network still matches by
        // gateway IP and subnet.
        assert_eq!(s.find_network(&weak), Some(0));
        // Subnet only.
        let bare = NetworkIdentity {
            subnet: net24(),
            gateway_ip: None,
            gateway_mac: None,
            dns_suffix: None,
        };
        assert_eq!(s.find_network(&bare), Some(0));
    }

    #[test]
    fn baseline_then_new_devices() {
        let mut s = KnownStore::new();
        let mut a = alive(10, Some(mac(10)), Some("OFFICE-PC"));
        a.kind = DeviceKind::Computer;
        let b = alive(11, None, None);
        let mut dead = Host::new(ip(12));
        dead.merge_neighbor(Some(mac(12)), false);
        let out = s.record_scan(&ident(), &[a.clone(), b.clone(), dead.clone()], NOW);
        assert!(out.baseline);
        assert!(out.new_devices.is_empty());
        assert_eq!(out.seen, 2);
        let net = &s.networks[0];
        assert_eq!(net.scans, 1);
        assert_eq!(net.devices.len(), 2);
        assert!(net.devices.iter().all(|d| d.acknowledged));
        let d = net.device(&DeviceKey::Mac(mac(10))).unwrap();
        assert_eq!(d.last_name.as_deref(), Some("OFFICE-PC"));
        assert_eq!(d.kind, DeviceKind::Computer);
        assert!(net.device(&DeviceKey::Ip(ip(11))).is_some());
        assert!(!net.is_new(&a));

        // Second scan: the PC moved to .20, a new phone appeared.
        let mut a2 = alive(20, Some(mac(10)), None);
        a2.kind = DeviceKind::Unknown;
        let phone = alive(30, Some(mac(30)), None);
        let net_id = ident().id();
        assert!(s.network(&net_id).unwrap().is_new(&phone));
        let out = s.record_scan(&ident(), &[a2.clone(), phone.clone()], NOW + DAY);
        assert!(!out.baseline);
        assert_eq!(out.new_devices, vec![DeviceKey::Mac(mac(30))]);
        let net = s.network(&net_id).unwrap();
        let d = net.device(&DeviceKey::Mac(mac(10))).unwrap();
        assert_eq!(d.last_ip, ip(20));
        assert_eq!(d.ips, vec![ip(20), ip(10)]);
        assert_eq!(d.seen_count, 2);
        assert_eq!(
            d.last_name.as_deref(),
            Some("OFFICE-PC"),
            "kept when the scan had no name"
        );
        assert_eq!(
            d.kind,
            DeviceKind::Computer,
            "kept when the scan did not know"
        );
        assert_eq!(d.last_seen, NOW + DAY);
        assert_eq!(d.first_seen, NOW);
        assert!(net.is_new(&phone));
        assert_eq!(net.new_count(), 1);
        let offline: Vec<DeviceKey> = net
            .offline(&[a2, phone.clone()])
            .iter()
            .map(|d| d.key)
            .collect();
        assert_eq!(offline, vec![DeviceKey::Ip(ip(11))]);

        assert!(s.mark_known(&net_id, &DeviceKey::Mac(mac(30))));
        assert!(!s.network(&net_id).unwrap().is_new(&phone));
        assert!(!s.mark_known(&net_id, &DeviceKey::Mac(mac(99))));
        assert!(!s.mark_known("nope", &DeviceKey::Mac(mac(30))));

        // Third scan: two more new ones, then "Mark all known".
        s.record_scan(
            &ident(),
            &[
                alive(40, Some(mac(40)), None),
                alive(41, Some(mac(41)), None),
            ],
            NOW + 2 * DAY,
        );
        assert_eq!(s.mark_all_known(&net_id), 2);
        assert_eq!(s.network(&net_id).unwrap().new_count(), 0);
    }

    #[test]
    fn ips_capped_most_recent_first() {
        let mut s = KnownStore::new();
        for (i, last) in [10u8, 11, 12, 13, 14, 11].iter().enumerate() {
            s.record_scan(
                &ident(),
                &[alive(*last, Some(mac(1)), None)],
                NOW + i as i64,
            );
        }
        let d = &s.networks[0].devices[0];
        assert_eq!(d.ips, vec![ip(11), ip(14), ip(13), ip(12)]);
        assert_eq!(d.last_ip, ip(11));
        assert_eq!(d.seen_count, 6);
    }

    #[test]
    fn rekeying() {
        let mut s = KnownStore::new();
        // Seen first without a MAC (routed), later with one.
        s.record_scan(&ident(), &[alive(10, None, Some("BOX"))], NOW);
        let id = ident().id();
        s.rename(&id, &DeviceKey::Ip(ip(10)), Some("My box"));
        s.record_scan(&ident(), &[alive(10, Some(mac(10)), None)], NOW + 1);
        let net = s.network(&id).unwrap();
        assert_eq!(net.devices.len(), 1);
        let d = net.device(&DeviceKey::Mac(mac(10))).unwrap();
        assert_eq!(d.custom_name.as_deref(), Some("My box"));
        assert_eq!(d.mac, Some(mac(10)));
        // The MAC becomes shared by two IPs (a repeater): the device at its
        // last IP keeps its record under MacIp, the other is new.
        let mut h1 = alive(10, Some(mac(10)), None);
        let mut h2 = alive(11, Some(mac(10)), None);
        h1.shared_mac = true;
        h2.shared_mac = true;
        let out = s.record_scan(&ident(), &[h1, h2], NOW + 2);
        assert_eq!(out.new_devices, vec![DeviceKey::MacIp(mac(10), ip(11))]);
        let net = s.network(&id).unwrap();
        assert_eq!(net.devices.len(), 2);
        let d = net.device(&DeviceKey::MacIp(mac(10), ip(10))).unwrap();
        assert_eq!(d.custom_name.as_deref(), Some("My box"));
        assert_eq!(d.seen_count, 3);
    }

    #[test]
    fn edits() {
        let mut s = KnownStore::new();
        s.record_scan(
            &ident(),
            &[
                alive(10, Some(mac(10)), None),
                alive(11, Some(mac(11)), None),
            ],
            NOW,
        );
        let id = ident().id();
        let k = DeviceKey::Mac(mac(10));
        assert!(s.rename(&id, &k, Some("  Kitchen\u{202E} TV ")));
        assert_eq!(
            s.network(&id)
                .unwrap()
                .device(&k)
                .unwrap()
                .custom_name
                .as_deref(),
            Some("Kitchen TV")
        );
        assert!(s.rename(&id, &k, Some("\u{200B}")));
        assert_eq!(
            s.network(&id).unwrap().device(&k).unwrap().custom_name,
            None
        );
        assert!(s.set_no_probe(&id, &k, true));
        assert!(s.network(&id).unwrap().device(&k).unwrap().no_probe);
        assert!(s.set_label(&id, Some("Home")));
        assert_eq!(s.network(&id).unwrap().label.as_deref(), Some("Home"));
        assert!(s.forget(&id, &k));
        assert!(!s.forget(&id, &k));
        assert_eq!(s.network(&id).unwrap().devices.len(), 1);
        assert!(s.has_pending());
        assert!(s.forget_network(&id));
        assert!(s.networks.is_empty());
        s.clear_pending();
        assert!(!s.has_pending());
    }

    #[test]
    fn device_pruning() {
        let mut s = KnownStore::new();
        let id = ident().id();
        let hosts: Vec<Host> = (0..MAX_DEVICES as u32 + 10)
            .map(|i| {
                let b = i.to_be_bytes();
                let mut h = Host::new(Ipv4Addr::new(198, 18, b[2], b[3]));
                h.merge_neighbor(Some(Mac([0x02, 0, b[0], b[1], b[2], b[3]])), true);
                h
            })
            .collect();
        // Baseline with the first 100, so they have the oldest last_seen.
        s.record_scan(&ident(), &hosts[..100], NOW);
        let named = DeviceKey::for_host(&hosts[0]);
        s.rename(&id, &named, Some("Keep me"));
        s.record_scan(&ident(), &hosts[100..], NOW + DAY);
        let net = s.network(&id).unwrap();
        assert_eq!(net.devices.len(), MAX_DEVICES);
        assert!(net.device(&named).is_some(), "named device survives");
        // The 10 dropped are unnamed ones from the first scan.
        let old_left = net.devices.iter().filter(|d| d.last_seen == NOW).count();
        assert_eq!(old_left, 100 - 10);
        assert!(net.devices.windows(2).all(|w| w[0].key < w[1].key));
    }

    #[test]
    fn network_lru() {
        let mut s = KnownStore::new();
        for i in 0..(MAX_NETWORKS as u8 + 3) {
            let id = NetworkIdentity {
                subnet: Ipv4Net::new(Ipv4Addr::new(198, 18, i, 0), 24),
                gateway_ip: None,
                gateway_mac: Some(Mac([0x02, 9, 9, 9, 9, i])),
                dns_suffix: None,
            };
            // Scan times out of order: the oldest are i = 0, 1, 2.
            s.record_scan(&id, &[], NOW + i64::from(i) * 10);
        }
        assert_eq!(s.networks.len(), MAX_NETWORKS);
        assert!(s.networks.iter().all(|n| n.last_scan >= NOW + 30));
        // Rescanning an old network keeps it even if it is the oldest.
        let old = NetworkIdentity {
            subnet: "198.19.200.0/24".parse().unwrap(),
            gateway_ip: None,
            gateway_mac: Some(Mac([0x02, 8, 8, 8, 8, 8])),
            dns_suffix: None,
        };
        s.record_scan(&old, &[], 0);
        assert!(s.network(&old.id()).is_some());
        assert_eq!(s.networks.len(), MAX_NETWORKS);
    }

    #[test]
    fn json_round_trip_and_robust_load() {
        let mut s = KnownStore::new();
        s.record_scan(
            &ident(),
            &[alive(10, Some(mac(10)), Some("PC")), alive(11, None, None)],
            NOW,
        );
        let json = s.to_json();
        assert!(
            json.contains("\"key\": \"mac:02:00:00:00:01:0A\""),
            "{json}"
        );
        assert!(json.contains("\"key\": \"ip:192.0.2.11\""), "{json}");
        assert!(json.contains("\"subnet\": \"192.0.2.0/24\""), "{json}");
        let back = KnownStore::from_json(&json).unwrap();
        assert_eq!(back, s);

        // A bad device, a bad network and an unknown kind are tolerated.
        let messy = r#"{"version":1,"networks":[
            {"id":"net=192.0.2.0/24","subnet":"192.0.2.0/24","devices":[
                {"key":"mac:zz","last_ip":"192.0.2.3"},
                {"key":"ip:192.0.2.4","last_ip":"192.0.2.4","kind":"hovercraft",
                 "custom_name":"\u202eevil","ips":["192.0.2.9","192.0.2.4","192.0.2.9"]}
            ]},
            {"id":"x","subnet":"not a subnet"},
            42
        ]}"#;
        let s = KnownStore::from_json(messy).unwrap();
        assert_eq!(s.networks.len(), 1);
        let d = &s.networks[0].devices;
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].kind, DeviceKind::Unknown);
        assert_eq!(d[0].custom_name.as_deref(), Some("evil"));
        assert_eq!(d[0].ips, vec![ip(4), ip(9)]);

        assert!(matches!(
            KnownStore::from_json("{nope"),
            Err(LoadError::Syntax(_))
        ));
        assert!(matches!(
            KnownStore::from_json("[1]"),
            Err(LoadError::Invalid(_))
        ));
        assert!(matches!(
            KnownStore::from_json(r#"{"version":"x"}"#),
            Err(LoadError::Invalid(_))
        ));
        assert_eq!(
            KnownStore::from_json(r#"{"version":7}"#),
            Err(LoadError::TooNew(7))
        );
        assert_eq!(
            KnownStore::from_json(r#"{"version":1}"#),
            Ok(KnownStore::new())
        );
    }

    #[test]
    fn migrate_v0() {
        let v0 = r#"{"networks":[{"id":"gw=02:00:00:00:00:01|192.0.2.0/24","subnet":"192.0.2.0/24",
            "gateway_ip":"192.0.2.1","gateway_mac":"02-00-00-00-00-01","first_seen":100,"last_scan":200,
            "devices":[
              {"mac":"02:00:00:00:01:0a","ip":"192.0.2.10","name":"Desk","kind":"computer","first_seen":100,"last_seen":200},
              {"ip":"192.0.2.11","last_name":"printer","first_seen":150,"last_seen":150}
            ]}]}"#;
        let s = KnownStore::from_json(v0).unwrap();
        assert_eq!(s.version, STORE_VERSION);
        let n = &s.networks[0];
        assert_eq!(n.scans, 1);
        assert_eq!(n.gateway_mac, Some(GW_MAC));
        assert_eq!(n.devices.len(), 2);
        let d = n.device(&DeviceKey::Mac(mac(10))).unwrap();
        assert_eq!(d.custom_name.as_deref(), Some("Desk"));
        assert_eq!(d.ips, vec![ip(10)]);
        assert_eq!(d.kind, DeviceKind::Computer);
        assert!(d.acknowledged && d.seen_count == 1);
        let p = n.device(&DeviceKey::Ip(ip(11))).unwrap();
        assert_eq!(p.last_name.as_deref(), Some("printer"));
        assert_eq!(p.last_ip, ip(11));
        // The next scan treats it as an existing network (no new baseline).
        let mut s = s;
        let out = s.record_scan(&ident(), &[alive(12, Some(mac(12)), None)], NOW);
        assert!(!out.baseline);
        assert_eq!(out.new_devices.len(), 1);
    }

    #[test]
    fn sanitize_merges_duplicates() {
        let mut s = KnownStore::new();
        s.record_scan(&ident(), &[alive(10, Some(mac(10)), None)], NOW);
        let mut dup = s.networks[0].clone();
        dup.devices[0].last_seen = NOW + 5;
        dup.devices[0].last_ip = ip(77);
        dup.devices.push(dup.devices[0].clone());
        s.networks.push(dup);
        s.sanitize();
        assert_eq!(s.networks.len(), 1);
        let d = &s.networks[0].devices;
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].last_ip, ip(77));
        assert_eq!(d[0].ips[0], ip(77));
    }

    #[test]
    fn merge_from_disk_two_writers() {
        // Both processes start from the same file.
        let mut base = KnownStore::new();
        base.record_scan(
            &ident(),
            &[
                alive(10, Some(mac(10)), None),
                alive(11, Some(mac(11)), None),
                alive(12, Some(mac(12)), None),
            ],
            NOW,
        );
        base.rename(&ident().id(), &DeviceKey::Mac(mac(12)), Some("Old name"));
        base.clear_pending();
        let file = base.to_json();
        let id = ident().id();

        // The GUI forgets .10, clears the name of .12 and scans later.
        let mut gui = KnownStore::from_json(&file).unwrap();
        assert!(gui.forget(&id, &DeviceKey::Mac(mac(10))));
        assert!(gui.rename(&id, &DeviceKey::Mac(mac(12)), None));
        gui.record_scan(&ident(), &[alive(11, Some(mac(11)), None)], NOW + 2 * DAY);

        // Meanwhile the CLI (--remember) scans and finds a new device.
        let mut cli = KnownStore::from_json(&file).unwrap();
        cli.record_scan(
            &ident(),
            &[
                alive(10, Some(mac(10)), None),
                alive(20, Some(mac(20)), None),
            ],
            NOW + DAY,
        );
        let disk = KnownStore::from_json(&cli.to_json()).unwrap();

        gui.merge_from_disk(disk);
        let net = gui.network(&id).unwrap();
        assert!(
            net.device(&DeviceKey::Mac(mac(10))).is_none(),
            "forget wins"
        );
        assert_eq!(
            net.device(&DeviceKey::Mac(mac(12))).unwrap().custom_name,
            None,
            "cleared name wins"
        );
        let new = net.device(&DeviceKey::Mac(mac(20))).unwrap();
        assert!(!new.acknowledged, "the CLI's new device stays new");
        assert_eq!(net.scans, 2);
        assert_eq!(net.last_scan, NOW + 2 * DAY);
        assert_eq!(
            net.device(&DeviceKey::Mac(mac(11))).unwrap().last_seen,
            NOW + 2 * DAY
        );
        // Merging is idempotent.
        let again = KnownStore::from_json(&gui.to_json()).unwrap();
        let mut twice = gui.clone();
        twice.merge_from_disk(again);
        assert_eq!(twice.networks, gui.networks);

        // A forgotten network is not resurrected by the disk copy.
        let mut g2 = KnownStore::from_json(&file).unwrap();
        g2.forget_network(&id);
        g2.merge_from_disk(KnownStore::from_json(&file).unwrap());
        assert!(g2.networks.is_empty());
    }

    #[test]
    fn journal_edge_cases() {
        let mut base = KnownStore::new();
        base.record_scan(
            &ident(),
            &[
                alive(10, Some(mac(10)), None),
                alive(11, Some(mac(11)), None),
            ],
            NOW,
        );
        let file = base.to_json();
        let id = ident().id();

        // Forgotten, then found again by a later scan before the write:
        // the fresh record stays (as a new device), the disk copy does not
        // bring the old one back.
        let mut gui = KnownStore::from_json(&file).unwrap();
        gui.forget(&id, &DeviceKey::Mac(mac(10)));
        gui.record_scan(&ident(), &[alive(10, Some(mac(10)), None)], NOW + DAY);
        gui.merge_from_disk(KnownStore::from_json(&file).unwrap());
        let d = gui
            .network(&id)
            .unwrap()
            .device(&DeviceKey::Mac(mac(10)))
            .unwrap();
        assert!(!d.acknowledged);
        assert_eq!(d.first_seen, NOW + DAY);

        // A network forgotten and scanned again is kept, without the old
        // devices.
        let mut gui = KnownStore::from_json(&file).unwrap();
        gui.forget_network(&id);
        gui.record_scan(&ident(), &[alive(12, Some(mac(12)), None)], NOW + DAY);
        gui.merge_from_disk(KnownStore::from_json(&file).unwrap());
        let net = gui.network(&id).unwrap();
        assert_eq!(net.devices.len(), 1);
        assert_eq!(net.scans, 1);

        // "Mark all known" does not acknowledge what another writer added.
        let mut s = KnownStore::from_json(&file).unwrap();
        s.record_scan(&ident(), &[alive(20, Some(mac(20)), None)], NOW + DAY);
        let mut cli = KnownStore::from_json(&file).unwrap();
        cli.record_scan(&ident(), &[alive(21, Some(mac(21)), None)], NOW + DAY);
        assert_eq!(s.mark_all_known(&id), 1);
        s.merge_from_disk(KnownStore::from_json(&cli.to_json()).unwrap());
        let net = s.network(&id).unwrap();
        assert!(net.device(&DeviceKey::Mac(mac(20))).unwrap().acknowledged);
        assert!(!net.device(&DeviceKey::Mac(mac(21))).unwrap().acknowledged);

        // A cleared name made under a weak id survives the upgrade of the
        // identity (the journal follows the new id).
        let weak = NetworkIdentity {
            gateway_mac: None,
            ..ident()
        };
        let mut w = KnownStore::new();
        w.record_scan(&weak, &[alive(10, Some(mac(10)), None)], NOW);
        w.rename(&weak.id(), &DeviceKey::Mac(mac(10)), Some("Desk"));
        let disk = w.to_json();
        w.clear_pending();
        w.rename(&weak.id(), &DeviceKey::Mac(mac(10)), None);
        w.record_scan(&ident(), &[alive(10, Some(mac(10)), None)], NOW + 1);
        w.merge_from_disk(KnownStore::from_json(&disk).unwrap());
        assert_eq!(w.networks.len(), 1);
        let net = w.network(&id).unwrap();
        assert_eq!(
            net.device(&DeviceKey::Mac(mac(10))).unwrap().custom_name,
            None
        );
    }

    #[test]
    fn scan_without_gateway_mac_keeps_the_strong_id() {
        let mut s = KnownStore::new();
        s.record_scan(&ident(), &[alive(10, Some(mac(10)), None)], NOW);
        let id = ident().id();
        s.rename(&id, &DeviceKey::Mac(mac(10)), Some("Desk"));
        // The gateway's neighbor entry was missing this time.
        let weak = NetworkIdentity {
            gateway_mac: None,
            ..ident()
        };
        let out = s.record_scan(&weak, &[alive(10, Some(mac(10)), None)], NOW + 1);
        assert_eq!(out.network_id, id, "not downgraded to gwip=");
        assert_eq!(s.networks.len(), 1);
        assert_eq!(s.networks[0].id, id);
        assert_eq!(s.networks[0].gateway_mac, Some(GW_MAC));
        // No gateway at all: still the same, strong network.
        let bare = NetworkIdentity {
            gateway_ip: None,
            gateway_mac: None,
            dns_suffix: None,
            ..ident()
        };
        assert_eq!(s.record_scan(&bare, &[], NOW + 2).network_id, id);
        assert_eq!(s.networks[0].gateway_ip, Some(ip(1)));
        // The journal still points at the network.
        let disk = KnownStore::from_json(&s.to_json()).unwrap();
        s.merge_from_disk(disk);
        let d = s.network(&id).unwrap().device(&DeviceKey::Mac(mac(10)));
        assert_eq!(d.unwrap().custom_name.as_deref(), Some("Desk"));
    }

    #[test]
    fn rekeyed_devices_do_not_come_back_from_disk() {
        // On disk: one device seen without a MAC (routed scan) and one with
        // a MAC that later becomes shared by a repeater.
        let mut base = KnownStore::new();
        base.record_scan(
            &ident(),
            &[alive(10, None, None), alive(20, Some(mac(20)), None)],
            NOW,
        );
        let id = ident().id();
        base.rename(&id, &DeviceKey::Ip(ip(10)), Some("Box"));
        base.clear_pending();
        let file = base.to_json();

        let mut gui = KnownStore::from_json(&file).unwrap();
        let mut s1 = alive(20, Some(mac(20)), None);
        let mut s2 = alive(21, Some(mac(20)), None);
        s1.shared_mac = true;
        s2.shared_mac = true;
        gui.record_scan(
            &ident(),
            &[alive(10, Some(mac(10)), None), s1, s2],
            NOW + DAY,
        );
        assert!(gui.has_pending());
        gui.merge_from_disk(KnownStore::from_json(&file).unwrap());
        let net = gui.network(&id).unwrap();
        let mut keys: Vec<DeviceKey> = net.devices.iter().map(|d| d.key).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                DeviceKey::Mac(mac(10)),
                DeviceKey::MacIp(mac(20), ip(20)),
                DeviceKey::MacIp(mac(20), ip(21)),
            ],
            "no ghost ip:… or mac:… record from the disk copy"
        );
        let d = net.device(&DeviceKey::Mac(mac(10))).unwrap();
        assert_eq!(d.custom_name.as_deref(), Some("Box"));
        assert_eq!(d.mac, Some(mac(10)));
        // Idempotent: writing and merging again changes nothing.
        let again = KnownStore::from_json(&gui.to_json()).unwrap();
        let before = gui.networks.clone();
        gui.merge_from_disk(again);
        assert_eq!(gui.networks, before);
    }

    #[test]
    fn another_writers_rename_is_kept() {
        let mut base = KnownStore::new();
        base.record_scan(
            &ident(),
            &[
                alive(10, Some(mac(10)), None),
                alive(11, Some(mac(11)), None),
            ],
            NOW,
        );
        let id = ident().id();
        base.rename(&id, &DeviceKey::Mac(mac(10)), Some("Old"));
        base.set_label(&id, Some("Home"));
        base.clear_pending();
        let file = base.to_json();

        // This process loaded the file and renames .11 only.
        let mut gui = KnownStore::from_json(&file).unwrap();
        gui.rename(&id, &DeviceKey::Mac(mac(11)), Some("Mine"));
        // Another instance renamed .10 and relabelled the network meanwhile.
        let mut other = KnownStore::from_json(&file).unwrap();
        other.rename(&id, &DeviceKey::Mac(mac(10)), Some("Theirs"));
        other.set_label(&id, Some("Flat"));
        gui.merge_from_disk(KnownStore::from_json(&other.to_json()).unwrap());
        let net = gui.network(&id).unwrap();
        let name = |m: u8| {
            net.device(&DeviceKey::Mac(mac(m)))
                .unwrap()
                .custom_name
                .clone()
        };
        assert_eq!(name(10).as_deref(), Some("Theirs"));
        assert_eq!(name(11).as_deref(), Some("Mine"));
        assert_eq!(net.label.as_deref(), Some("Flat"));
    }
}
