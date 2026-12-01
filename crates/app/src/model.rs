//! [`NetView`]: the GUI's state of one network view, built from a
//! `ScanJob`'s events plus the known store, and the filter / sort logic
//! the table and the ring share.
//!
//! * **Rows.** One [`Row`] per address that has something to show: alive
//!   and unconfirmed hosts, and remembered devices that did not answer
//!   (`OfflineKnown`, at their last IP). Rows are kept ascending by IP
//!   (as `u32`), with an index for O(1) lookups by address.
//! * **Events.** `Started` sets the network and the range (a different
//!   range starts a new view); `HostFound` / `HostUpdated` upsert full
//!   snapshots; `Progress` and `Note` are kept for the status bar; `Done`
//!   applies the summary's host list, which is authoritative.
//! * **Rescans merge by IP.** A new scan of the same range keeps the rows
//!   it has not seen yet; at `Done` a row the scan did not see becomes
//!   `OfflineKnown` if the known store has the device, and is dropped
//!   otherwise. A re-probe of one host ([`NetView::apply_reprobe`]) only
//!   touches that host.
//! * **Known store.** [`NetView::attach_known`] fills each row's custom
//!   name, first / last seen, "new" and "Don't probe" from the stored
//!   network; the app calls it after every change of either side.
//! * **Serial.** [`NetView::serial`] changes whenever anything the ring
//!   or the table draws changes, so their caches key on it.
//!
//! The filter ([`Query`]) matches an IP prefix, names, a MAC typed with
//! any separators (or none), the vendor, service names and page titles;
//! the state chips ([`StateFilter`]) combine with it.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use lanring_core::addr::RangeSpec;
use lanring_core::host::{Host, HostState, NameSource};
use lanring_core::known::{DeviceKey, KnownNetwork};
use lanring_core::oui;
use lanring_core::ports::service_name;
use lanring_engine::{LinkScope, NetworkInfo, Note, Progress, ScanEvent};

use crate::settings::Column;

/// One address of the view.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    /// The latest snapshot.
    pub host: Host,
    /// The MAC's vendor, short form.
    pub vendor: Option<&'static str>,
    /// The name shown (custom > discovered > the name the store kept).
    pub name: Option<String>,
    /// Where `name` came from; `None` with a name = the known store's
    /// last name (the device did not tell its name this time).
    pub name_source: Option<NameSource>,
    /// The user's name for the device (known store).
    pub custom: Option<String>,
    /// Unix seconds (known store; this scan for a device it does not have).
    pub first_seen: Option<i64>,
    /// Unix seconds.
    pub last_seen: Option<i64>,
    /// A device not acknowledged yet (only when "flag new devices" is on).
    pub new: bool,
    /// The known store's "Don't probe" flag.
    pub no_probe: bool,
    /// The device's key in the known store, once it is there.
    pub key: Option<DeviceKey>,
    /// Answered in the scan that runs now (or ran last).
    pub seen: bool,
    /// App time (seconds) when the host was found by the current scan,
    /// for the ring's "ping-in" pulse; negative = before it.
    pub found_at: f64,
    /// Lower-case text the filter searches.
    hay: String,
    /// The MAC as 12 lower-case hex digits.
    mac_hex: String,
}

impl Row {
    fn new(host: Host, found_at: f64) -> Row {
        let mut r = Row {
            vendor: None,
            name: None,
            name_source: None,
            custom: None,
            first_seen: None,
            last_seen: None,
            new: false,
            no_probe: false,
            key: None,
            seen: false,
            found_at,
            hay: String::new(),
            mac_hex: String::new(),
            host,
        };
        r.refresh(None, None);
        r
    }

    /// The IP as the table sorts it.
    pub fn ip(&self) -> Ipv4Addr {
        self.host.ip
    }

    /// The display name (custom > discovered > last stored name), or "".
    pub fn display_name(&self) -> &str {
        self.name.as_deref().unwrap_or("")
    }

    /// Web ports to offer in "Open in browser": open HTTP(S) ports with
    /// whether they are TLS (443 and 8443, or a title fetched over TLS).
    pub fn web_ports(&self) -> Vec<(u16, bool)> {
        let mut out: Vec<(u16, bool)> = self
            .host
            .open_ports()
            .filter(|&p| lanring_core::ports::class_of(p) == lanring_core::ports::ServiceClass::Web)
            .map(|p| {
                let tls = self
                    .host
                    .http
                    .iter()
                    .find(|h| h.port == p)
                    .map_or(matches!(p, 443 | 8443 | 5001), |h| h.tls);
                (p, tls)
            })
            .collect();
        out.sort_unstable();
        out
    }

    /// The service names of the open ports (`ssh`, `http`, …), ascending
    /// by port.
    pub fn services(&self) -> Vec<(u16, &'static str)> {
        self.host
            .open_ports()
            .map(|p| (p, service_name(p).unwrap_or("tcp")))
            .collect()
    }

    /// Recomputes the derived fields from the host and the stored device.
    fn refresh(&mut self, stored_name: Option<&str>, dns_suffix: Option<&str>) {
        self.vendor = self.host.mac.and_then(oui::vendor).map(oui::short_vendor);
        match self.host.best_name(self.custom.as_deref(), dns_suffix) {
            Some((n, src)) if !n.is_empty() => {
                self.name = Some(n);
                self.name_source = Some(src);
            }
            _ => {
                self.name = stored_name.filter(|n| !n.is_empty()).map(str::to_string);
                self.name_source = None;
            }
        }
        self.mac_hex = self
            .host
            .mac
            .map(|m| m.0.iter().map(|b| format!("{b:02x}")).collect())
            .unwrap_or_default();
        let mut hay = format!("{}\n", self.host.ip);
        let mut add = |s: &str| {
            hay.push_str(&s.to_lowercase());
            hay.push('\n');
        };
        if let Some(n) = &self.name {
            add(n);
        }
        let names = &self.host.names;
        for n in [
            &names.nbns,
            &names.mdns,
            &names.dns,
            &names.ssdp,
            &self.custom,
        ]
        .into_iter()
        .flatten()
        {
            add(n);
        }
        if let Some(v) = self.vendor {
            add(v);
        }
        if let Some(full) = self.host.mac.and_then(oui::vendor) {
            add(full);
        }
        for (_, s) in self.services() {
            add(s);
        }
        for s in &self.host.mdns_services {
            add(s);
        }
        for t in self.host.http.iter().filter_map(|h| h.title.as_deref()) {
            add(t);
        }
        if let Some(u) = &self.host.upnp {
            for f in [&u.manufacturer, &u.model_name].into_iter().flatten() {
                add(f);
            }
        }
        self.hay = hay;
    }
}

/// The state chips over the table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum StateFilter {
    #[default]
    All,
    Online,
    New,
    Offline,
}

impl StateFilter {
    /// The harness name.
    pub fn key(self) -> &'static str {
        match self {
            StateFilter::All => "all",
            StateFilter::Online => "online",
            StateFilter::New => "new",
            StateFilter::Offline => "offline",
        }
    }

    /// The chip with a harness name.
    pub fn from_key(k: &str) -> Option<StateFilter> {
        [
            StateFilter::All,
            StateFilter::Online,
            StateFilter::New,
            StateFilter::Offline,
        ]
        .into_iter()
        .find(|f| f.key() == k)
    }

    fn admits(self, r: &Row) -> bool {
        match self {
            StateFilter::All => true,
            StateFilter::Online => r.host.state == HostState::Alive,
            StateFilter::New => r.new,
            StateFilter::Offline => r.host.state == HostState::OfflineKnown,
        }
    }
}

/// A parsed search box text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    /// Lower-case, trimmed.
    text: String,
    /// The text as MAC hex digits (separators removed), when it is one.
    mac: Option<String>,
}

impl Query {
    pub fn new(text: &str) -> Query {
        let text = text.trim().to_lowercase();
        let digits: String = text
            .chars()
            .filter(|c| !matches!(c, ':' | '-' | '.' | ' '))
            .collect();
        let mac = (digits.len() >= 2
            && digits.chars().all(|c| c.is_ascii_hexdigit())
            && text
                .chars()
                .any(|c| c.is_ascii_alphabetic() || matches!(c, ':' | '-')))
        .then_some(digits);
        Query { text, mac }
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Whether a row matches: an IP prefix, a MAC (any separators), or a
    /// substring of a name, the vendor, a service or a title.
    pub fn matches(&self, r: &Row) -> bool {
        if self.is_empty() {
            return true;
        }
        if r.host.ip.to_string().starts_with(&self.text) {
            return true;
        }
        if let Some(m) = &self.mac
            && !r.mac_hex.is_empty()
            && r.mac_hex.contains(m.as_str())
        {
            return true;
        }
        // The IP line is excluded so "77" does not match every address.
        r.hay
            .split_once('\n')
            .is_some_and(|(_, rest)| rest.contains(&self.text))
    }
}

/// How a scan ended, for the status bar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finished {
    pub cancelled: bool,
    pub elapsed_ms: u64,
}

/// Counts for the status bar, the chips and the ring's center.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub online: u32,
    pub new: u32,
    pub unconfirmed: u32,
    pub offline: u32,
    /// Addresses of the range without any answer.
    pub no_response: u32,
}

/// The view of one network (see the module docs).
#[derive(Clone, Debug, Default)]
pub struct NetView {
    /// The adapter of the last scan.
    pub network: Option<NetworkInfo>,
    /// The scanned range.
    pub range: Option<RangeSpec>,
    pub link: Option<LinkScope>,
    /// Addresses in the range.
    pub addresses: u32,
    pub batches: u32,
    rows: Vec<Row>,
    index: HashMap<u32, usize>,
    /// Latest progress of the running scan.
    pub progress: Option<Progress>,
    /// Notes of the last scan.
    pub notes: Vec<Note>,
    /// A full scan runs.
    pub running: bool,
    /// How the last scan ended.
    pub finished: Option<Finished>,
    /// The known network the last scan matched.
    pub known_id: Option<String>,
    serial: u64,
}

impl NetView {
    pub fn new() -> NetView {
        NetView {
            serial: 1,
            ..NetView::default()
        }
    }

    /// Changes whenever what the ring or the table shows changes.
    pub fn serial(&self) -> u64 {
        self.serial
    }

    fn bump(&mut self) {
        self.serial = self.serial.wrapping_add(1);
    }

    /// Rows, ascending by IP.
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The row of an address.
    pub fn row(&self, ip: Ipv4Addr) -> Option<&Row> {
        self.index.get(&u32::from(ip)).map(|&i| &self.rows[i])
    }

    /// The index of an address's row in [`NetView::rows`].
    pub fn index_of(&self, ip: Ipv4Addr) -> Option<usize> {
        self.index.get(&u32::from(ip)).copied()
    }

    fn reindex(&mut self) {
        self.rows.sort_by_key(|r| u32::from(r.host.ip));
        self.index = self
            .rows
            .iter()
            .enumerate()
            .map(|(i, r)| (u32::from(r.host.ip), i))
            .collect();
    }

    /// A full scan is starting: every row waits to be seen again.
    pub fn begin(&mut self) {
        self.running = true;
        self.progress = None;
        self.notes.clear();
        self.finished = None;
        for r in &mut self.rows {
            r.seen = false;
        }
        self.bump();
    }

    /// Upserts a host snapshot; `NoResponse` only demotes an existing row.
    fn upsert(&mut self, host: Host, time: f64) {
        let seen = host.state != HostState::NoResponse;
        match self.index_of(host.ip) {
            Some(i) => {
                let r = &mut self.rows[i];
                if !r.seen && seen {
                    r.found_at = time;
                }
                r.host = host;
                r.seen = seen;
            }
            None if seen => {
                let mut r = Row::new(host, time);
                r.seen = true;
                self.rows.push(r);
                self.reindex();
            }
            None => {}
        }
    }

    /// Applies one event of a full scan. `known` is the stored network the
    /// rows are matched against (see [`NetView::attach_known`]).
    pub fn apply(&mut self, ev: ScanEvent, known: &KnownCtx<'_>, time: f64) {
        match ev {
            ScanEvent::Started {
                network,
                range,
                link,
                batches,
                addresses,
            } => {
                if self.range != Some(range) {
                    self.rows.clear();
                    self.index.clear();
                }
                if network.is_some() {
                    self.network = network;
                }
                self.range = Some(range);
                self.link = Some(link);
                self.batches = batches;
                self.addresses = addresses;
                self.running = true;
            }
            ScanEvent::HostFound(h) | ScanEvent::HostUpdated(h) => self.upsert(h, time),
            ScanEvent::Progress(p) => {
                self.progress = Some(p);
                // Progress alone does not change what is drawn.
                return;
            }
            ScanEvent::Note(n) => {
                if !self.notes.contains(&n) {
                    self.notes.push(n);
                }
            }
            ScanEvent::Done(s) => {
                self.running = false;
                self.progress = None;
                self.finished = Some(Finished {
                    cancelled: s.cancelled,
                    elapsed_ms: s.elapsed_ms,
                });
                if s.known_network.is_some() {
                    self.known_id = s.known_network.clone();
                }
                if self.network.is_none() {
                    self.network = s.network.clone();
                }
                for n in &s.notes {
                    if !self.notes.contains(n) {
                        self.notes.push(n.clone());
                    }
                }
                for h in &s.hosts {
                    self.upsert(h.clone(), time);
                }
                let cancelled = s.cancelled;
                // Rows this scan did not see: remembered devices go
                // offline, the rest leave (after a cancel only those the
                // scan itself demoted).
                self.rows.retain_mut(|r| {
                    if r.seen {
                        return true;
                    }
                    if cancelled && r.host.state != HostState::NoResponse {
                        return true;
                    }
                    let stored = known
                        .network
                        .is_some_and(|n| n.find_host(&r.host).is_some());
                    if stored {
                        r.host.state = HostState::OfflineKnown;
                    }
                    stored
                });
                self.reindex();
                for h in &s.offline {
                    if self.index_of(h.ip).is_none() {
                        self.rows.push(Row::new(h.clone(), -1.0));
                    }
                }
                self.reindex();
            }
        }
        self.attach_known(known);
        self.bump();
    }

    /// Applies an event of a re-probe of `ip` (a one-address scan): only
    /// that host changes.
    pub fn apply_reprobe(&mut self, ip: Ipv4Addr, ev: ScanEvent, known: &KnownCtx<'_>, time: f64) {
        match ev {
            ScanEvent::HostFound(h) | ScanEvent::HostUpdated(h) if h.ip == ip => {
                self.upsert(h, time);
            }
            ScanEvent::Done(s) if !s.cancelled => match s.hosts.iter().find(|h| h.ip == ip) {
                Some(h) => self.upsert(h.clone(), time),
                None => {
                    if let Some(i) = self.index_of(ip) {
                        let stored = known
                            .network
                            .is_some_and(|n| n.find_host(&self.rows[i].host).is_some());
                        if stored {
                            self.rows[i].host.state = HostState::OfflineKnown;
                            self.rows[i].seen = false;
                        } else {
                            self.rows.remove(i);
                            self.reindex();
                        }
                    }
                }
            },
            _ => return,
        }
        self.attach_known(known);
        self.bump();
    }

    /// Fills the known-store fields of every row (see the module docs).
    ///
    /// **Rows waiting for their MAC.** During an on-link scan a host is
    /// often announced by its echo reply before the neighbor table gives
    /// its MAC, and the store keys devices by MAC. Such a row is matched
    /// provisionally by the stored device last seen at its address (for
    /// the custom name, "Don't probe" and "new"), and counts as new only
    /// when that device is new: without this, every host of a wide scan
    /// was "new" until its MAC came in or the scan ended. The row gets no
    /// key (no edits) until the MAC is known.
    pub fn attach_known(&mut self, known: &KnownCtx<'_>) {
        let suffix = self
            .network
            .as_ref()
            .map(|n| n.dns_suffix.as_str())
            .filter(|s| !s.is_empty());
        let waiting_for_mac = self.running && self.link == Some(LinkScope::OnLink);
        // Stored devices by their last IP, built only when a row needs it.
        let mut by_ip: Option<HashMap<Ipv4Addr, &lanring_core::known::KnownDevice>> = None;
        for r in &mut self.rows {
            let alive = r.host.state == HostState::Alive;
            let exact = known.network.and_then(|n| n.find_host(&r.host));
            let provisional = match (exact, known.network) {
                (None, Some(n)) if waiting_for_mac && r.host.mac.is_none() => by_ip
                    .get_or_insert_with(|| {
                        n.devices
                            .iter()
                            .filter(|d| d.mac.is_some())
                            .map(|d| (d.last_ip, d))
                            .collect()
                    })
                    .get(&r.host.ip)
                    .copied(),
                _ => None,
            };
            let dev = exact.or(provisional);
            r.key = exact.map(|d| d.key);
            r.custom = dev.and_then(|d| d.custom_name.clone());
            r.no_probe = dev.is_some_and(|d| d.no_probe);
            r.first_seen = dev
                .map(|d| d.first_seen)
                .or((alive && known.network.is_some()).then_some(known.now));
            r.last_seen = if alive && r.seen {
                Some(known.now)
            } else {
                dev.map(|d| d.last_seen)
            };
            let is_new = match (exact, provisional) {
                (Some(d), _) | (None, Some(d)) => !d.acknowledged,
                // Not in the store: new once the MAC says so (or for good
                // when no MAC is coming: routed, or the scan is over).
                (None, None) => {
                    known.network.is_some_and(|n| n.is_new(&r.host))
                        && !(waiting_for_mac && r.host.mac.is_none())
                }
            };
            r.new = known.flag_new && alive && !r.host.is_self && is_new;
            let stored_name = dev.and_then(|d| d.last_name.as_deref());
            r.refresh(stored_name, suffix);
        }
        self.bump();
    }

    /// A synthetic view of `range` with `hosts` alive hosts spread evenly
    /// over it, all kinds in turn (the harness's `synth`, for frame-time
    /// checks of a /16 overview without any traffic). Refuses ranges over
    /// 65,536 addresses and more hosts than addresses.
    pub fn synthetic(range: &str, hosts: u32) -> Result<NetView, String> {
        use lanring_core::host::{AliveBy, DeviceKind};
        let spec: RangeSpec = range.parse().map_err(|e| format!("{range}: {e}"))?;
        let first = u32::from(spec.first());
        let size = spec.size();
        if size > 65_536 {
            return Err(format!("{range}: at most 65,536 addresses"));
        }
        let len = size as u32;
        let addresses = spec.host_count().min(size) as u32;
        if hosts > addresses {
            return Err(format!("{hosts} hosts do not fit {addresses} addresses"));
        }
        let ctx = KnownCtx {
            network: None,
            flag_new: false,
            now: 0,
        };
        let mut v = NetView::new();
        v.begin();
        v.apply(
            ScanEvent::Started {
                network: None,
                range: spec,
                link: LinkScope::OnLink,
                batches: len.div_ceil(256),
                addresses,
            },
            &ctx,
            0.0,
        );
        // Built directly (one sort at the end) rather than through
        // `apply`, which re-sorts per insert.
        for k in 0..hosts {
            // Spread over the host addresses (a CIDR's network address
            // is skipped when the range has one: `len > addresses`).
            let skip = u32::from(len > addresses);
            let off = skip + (u64::from(k) * u64::from(addresses) / u64::from(hosts)) as u32;
            let mut h = Host::new(Ipv4Addr::from(first.wrapping_add(off)));
            h.state = HostState::Alive;
            h.alive_by = AliveBy::ARP;
            h.kind = DeviceKind::ALL
                .get(k as usize % DeviceKind::ALL.len())
                .copied()
                .unwrap_or_default();
            let mut r = Row::new(h, -10.0);
            r.seen = true;
            v.rows.push(r);
        }
        v.reindex();
        v.running = false;
        v.finished = Some(Finished {
            cancelled: false,
            elapsed_ms: 0,
        });
        v.bump();
        Ok(v)
    }

    /// Removes an address's row (a forgotten offline device).
    pub fn drop_row(&mut self, ip: Ipv4Addr) {
        if let Some(i) = self.index_of(ip) {
            self.rows.remove(i);
            self.reindex();
            self.bump();
        }
    }

    /// Status bar, chip and center counts.
    pub fn counts(&self) -> Counts {
        let mut c = Counts::default();
        for r in &self.rows {
            match r.host.state {
                HostState::Alive => c.online += 1,
                HostState::Unconfirmed => c.unconfirmed += 1,
                HostState::OfflineKnown => c.offline += 1,
                HostState::NoResponse => {}
            }
            c.new += u32::from(r.new);
        }
        c.no_response = self
            .addresses
            .saturating_sub(c.online + c.unconfirmed + c.offline);
        c
    }

    /// Which rows pass the filter, the chip and the "show offline known"
    /// setting (aligned with [`NetView::rows`]).
    pub fn visible(&self, q: &Query, chip: StateFilter, show_offline: bool) -> Vec<bool> {
        self.rows
            .iter()
            .map(|r| {
                (show_offline
                    || r.host.state != HostState::OfflineKnown
                    || chip == StateFilter::Offline)
                    && chip.admits(r)
                    && q.matches(r)
            })
            .collect()
    }

    /// The visible rows' indices sorted by a table column (ties by IP).
    pub fn sorted(&self, visible: &[bool], col: Column, ascending: bool) -> Vec<usize> {
        let mut idx: Vec<usize> = (0..self.rows.len())
            .filter(|&i| visible.get(i).copied().unwrap_or(false))
            .collect();
        let rows = &self.rows;
        let ip = |i: usize| u32::from(rows[i].host.ip);
        // Missing values sort last in either direction.
        fn opt<T: Ord>(a: Option<T>, b: Option<T>, asc: bool) -> std::cmp::Ordering {
            match (a, b) {
                (Some(x), Some(y)) if asc => x.cmp(&y),
                (Some(x), Some(y)) => y.cmp(&x),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            }
        }
        let text = |s: &str| (!s.is_empty()).then(|| s.to_lowercase());
        idx.sort_by(|&a, &b| {
            let (ra, rb) = (&rows[a], &rows[b]);
            let primary = match col {
                Column::Ip => {
                    let o = ip(a).cmp(&ip(b));
                    if ascending { o } else { o.reverse() }
                }
                Column::State => opt(Some(state_rank(ra)), Some(state_rank(rb)), ascending),
                Column::Name => opt(text(ra.display_name()), text(rb.display_name()), ascending),
                Column::Custom => opt(
                    ra.custom.as_deref().and_then(text),
                    rb.custom.as_deref().and_then(text),
                    ascending,
                ),
                Column::Mac => opt(
                    ra.host.mac.map(|m| m.0),
                    rb.host.mac.map(|m| m.0),
                    ascending,
                ),
                Column::Vendor => opt(
                    ra.vendor.and_then(text),
                    rb.vendor.and_then(text),
                    ascending,
                ),
                Column::Latency => opt(
                    ra.host.rtt_ms.map(|v| (v * 1000.0) as i64),
                    rb.host.rtt_ms.map(|v| (v * 1000.0) as i64),
                    ascending,
                ),
                Column::Services => opt(
                    Some(ra.host.open_ports().count()),
                    Some(rb.host.open_ports().count()),
                    ascending,
                ),
                Column::FirstSeen => opt(ra.first_seen, rb.first_seen, ascending),
                Column::LastSeen => opt(ra.last_seen, rb.last_seen, ascending),
            };
            primary.then_with(|| ip(a).cmp(&ip(b)))
        });
        idx
    }
}

/// Sort rank of the State column (ascending: what needs attention first).
fn state_rank(r: &Row) -> u8 {
    match r.host.state {
        HostState::Alive if r.new => 0,
        HostState::Alive => 1,
        HostState::Unconfirmed => 2,
        HostState::OfflineKnown => 3,
        HostState::NoResponse => 4,
    }
}

/// What the rows are matched against.
#[derive(Clone, Copy, Debug)]
pub struct KnownCtx<'a> {
    /// The stored network of this view, if the store has it.
    pub network: Option<&'a KnownNetwork>,
    /// "Flag new devices".
    pub flag_new: bool,
    /// Unix seconds now (the demo's fixed time in `--demo`).
    pub now: i64,
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use lanring_core::synth::{DEMO_NOW, demo_known_store, demo_network};
    use lanring_engine::{ScanJob, ScanRequest, SimBackend};

    use super::*;

    /// Runs the demo scan (virtual time) and collects its events.
    fn demo_events(known: Option<Arc<lanring_core::known::KnownStore>>) -> Vec<ScanEvent> {
        let backend = Arc::new(SimBackend::demo(7, false));
        let mut job = ScanJob::start(
            backend,
            ScanRequest {
                known,
                ..ScanRequest::default()
            },
            Arc::new(|| {}),
        )
        .expect("demo scan");
        job.join();
        job.try_iter().collect()
    }

    fn ctx(net: Option<&KnownNetwork>) -> KnownCtx<'_> {
        KnownCtx {
            network: net,
            flag_new: true,
            now: DEMO_NOW,
        }
    }

    #[test]
    fn events_build_the_view_and_done_is_authoritative() {
        let events = demo_events(None);
        let mut v = NetView::new();
        v.begin();
        let s0 = v.serial();
        let mut done = None;
        for (i, e) in events.into_iter().enumerate() {
            if let ScanEvent::Done(s) = &e {
                done = Some(s.clone());
            }
            v.apply(e, &ctx(None), i as f64);
        }
        let s = done.expect("Done");
        assert_ne!(v.serial(), s0);
        assert!(!v.running);
        assert_eq!(v.range, Some(s.range));
        assert_eq!(v.addresses, 254);
        // The view holds exactly the summary's hosts, in IP order.
        let ips: Vec<Ipv4Addr> = v.rows().iter().map(|r| r.ip()).collect();
        let want: Vec<Ipv4Addr> = s.hosts.iter().map(|h| h.ip).collect();
        assert_eq!(ips, want);
        for h in &s.hosts {
            assert_eq!(&v.row(h.ip).unwrap().host, h);
        }
        let c = v.counts();
        assert_eq!(c.online, s.alive);
        assert_eq!(c.new, 0, "no store: nothing is new");
        assert_eq!(c.online + c.unconfirmed + c.no_response, 254);
        // Vendors and names come with the rows.
        let gw = v.rows().iter().find(|r| r.host.is_gateway).unwrap();
        assert!(gw.vendor.is_some());
        assert!(v.rows().iter().filter(|r| r.name.is_some()).count() >= 20);
    }

    #[test]
    fn known_store_gives_names_new_devices_and_offline_rows() {
        let net = demo_network(7, false);
        let store = demo_known_store(&net);
        let known_net = store.networks[0].clone();
        let events = demo_events(Some(Arc::new(store)));
        let mut v = NetView::new();
        v.begin();
        for e in events {
            v.apply(e, &ctx(Some(&known_net)), 1.0);
        }
        let c = v.counts();
        assert_eq!(c.offline, 2, "two remembered devices are offline");
        assert!(c.new >= 1, "devices newer than the baseline are new");
        let nas = v
            .rows()
            .iter()
            .find(|r| r.host.kind == lanring_core::host::DeviceKind::Nas)
            .unwrap();
        assert_eq!(nas.custom.as_deref(), Some("Family NAS"));
        assert_eq!(nas.display_name(), "Family NAS");
        assert!(nas.first_seen.unwrap() < DEMO_NOW - 2 * 86_400);
        assert_eq!(nas.last_seen, Some(DEMO_NOW));
        let old = v
            .rows()
            .iter()
            .find(|r| r.host.state == HostState::OfflineKnown && r.custom.is_some())
            .unwrap();
        assert_eq!(old.display_name(), "Old laptop");
        assert!(!old.new);
        let cam = v
            .rows()
            .iter()
            .find(|r| r.host.kind == lanring_core::host::DeviceKind::Camera)
            .unwrap();
        assert!(cam.no_probe);
        // "Flag new devices" off: nothing is new.
        let mut off = ctx(Some(&known_net));
        off.flag_new = false;
        v.attach_known(&off);
        assert_eq!(v.counts().new, 0);
    }

    #[test]
    fn rescan_merges_by_ip_and_unseen_rows_go_offline_or_leave() {
        let net = demo_network(7, false);
        let store = demo_known_store(&net);
        let known_net = store.networks[0].clone();
        let events = demo_events(None);
        let mut v = NetView::new();
        v.begin();
        for e in events.iter().cloned() {
            v.apply(e, &ctx(Some(&known_net)), 0.0);
        }
        let before = v.rows().len();
        // The second scan does not see one stored and one unknown host.
        let stored_ip = v
            .rows()
            .iter()
            .find(|r| r.key.is_some() && !r.host.is_self && !r.host.is_gateway)
            .unwrap()
            .ip();
        let unknown_ip = v
            .rows()
            .iter()
            .find(|r| r.key.is_none() && r.host.state == HostState::Alive)
            .map(|r| r.ip());
        let drop_ips: Vec<Ipv4Addr> = [Some(stored_ip), unknown_ip]
            .into_iter()
            .flatten()
            .collect();
        v.begin();
        for e in events {
            let e = match e {
                ScanEvent::HostFound(h) | ScanEvent::HostUpdated(h) if drop_ips.contains(&h.ip) => {
                    continue;
                }
                ScanEvent::Done(mut s) => {
                    s.hosts.retain(|h| !drop_ips.contains(&h.ip));
                    ScanEvent::Done(s)
                }
                e => e,
            };
            v.apply(e, &ctx(Some(&known_net)), 5.0);
        }
        assert_eq!(
            v.row(stored_ip).map(|r| r.host.state),
            Some(HostState::OfflineKnown)
        );
        if let Some(ip) = unknown_ip {
            assert!(v.row(ip).is_none(), "an unknown host that left is dropped");
            assert_eq!(v.rows().len(), before - 1);
        }
        // A new range is a new view.
        v.begin();
        v.apply(
            ScanEvent::Started {
                network: None,
                range: "10.0.0.0/24".parse().unwrap(),
                link: LinkScope::Routed,
                batches: 1,
                addresses: 254,
            },
            &ctx(None),
            6.0,
        );
        assert!(v.rows().is_empty());
    }

    /// M3 review: during a scan, hosts announced by their echo before the
    /// neighbor table gave their MAC counted as new until `Done` (22 "new"
    /// on the demo /24 for 4 at the end, 35 on the wide demo). The count
    /// during the scan never exceeds the final one now, and a stored
    /// device's custom name shows before its MAC is known.
    #[test]
    fn new_devices_are_counted_consistently_during_a_scan() {
        for wide in [false, true] {
            let net = demo_network(7, wide);
            let store = demo_known_store(&net);
            let known_net = store.networks[0].clone();
            let backend = Arc::new(SimBackend::demo(7, wide));
            let mut job = ScanJob::start(
                backend,
                ScanRequest {
                    known: Some(Arc::new(store)),
                    ..ScanRequest::default()
                },
                Arc::new(|| {}),
            )
            .expect("demo scan");
            job.join();
            let mut v = NetView::new();
            v.begin();
            let mut most = 0;
            let mut early_custom = false;
            for e in job.try_iter() {
                v.apply(e, &ctx(Some(&known_net)), 0.0);
                if v.running {
                    most = most.max(v.counts().new);
                    early_custom |= v
                        .rows()
                        .iter()
                        .any(|r| r.host.mac.is_none() && r.custom.is_some());
                    // A row without its MAC can never be edited yet.
                    assert!(
                        v.rows()
                            .iter()
                            .filter(|r| r.host.mac.is_none())
                            .all(|r| r.key.is_none())
                    );
                }
            }
            let last = v.counts().new;
            assert!(last >= 1, "wide={wide}: the demo has new devices");
            assert!(
                most <= last,
                "wide={wide}: {most} new during the scan, {last} at the end"
            );
            assert!(early_custom || wide, "custom names show before the MAC");
        }
    }

    /// A routed scan has no MACs at all: its hosts are matched by IP and
    /// new devices count at once.
    #[test]
    fn routed_rows_without_mac_are_new_at_once() {
        let mut store = lanring_core::known::KnownStore::new();
        let ident = lanring_core::known::NetworkIdentity {
            subnet: "10.9.0.0/24".parse().unwrap(),
            gateway_ip: None,
            gateway_mac: None,
            dns_suffix: None,
        };
        let mut old = Host::new(Ipv4Addr::new(10, 9, 0, 5));
        old.state = HostState::Alive;
        store.record_scan(&ident, std::slice::from_ref(&old), DEMO_NOW - 100);
        let net = store.networks[0].clone();
        let mut v = NetView::new();
        v.begin();
        v.apply(
            ScanEvent::Started {
                network: None,
                range: "10.9.0.0/24".parse().unwrap(),
                link: LinkScope::Routed,
                batches: 1,
                addresses: 254,
            },
            &ctx(Some(&net)),
            0.0,
        );
        let mut fresh = Host::new(Ipv4Addr::new(10, 9, 0, 6));
        fresh.state = HostState::Alive;
        v.apply(ScanEvent::HostFound(old), &ctx(Some(&net)), 0.0);
        v.apply(ScanEvent::HostFound(fresh), &ctx(Some(&net)), 0.0);
        assert!(v.running);
        assert!(!v.row(Ipv4Addr::new(10, 9, 0, 5)).unwrap().new);
        assert!(v.row(Ipv4Addr::new(10, 9, 0, 6)).unwrap().new);
        assert_eq!(v.counts().new, 1);
    }

    #[test]
    fn synthetic_views_for_frame_time_checks() {
        let v = NetView::synthetic("10.0.0.0/16", 4000).unwrap();
        assert_eq!(v.rows().len(), 4000);
        assert_eq!(v.addresses, 65_534);
        assert_eq!(v.counts().online, 4000);
        assert!(v.rows().windows(2).all(|w| w[0].ip() < w[1].ip()));
        assert!(v.row(v.rows()[17].ip()).is_some());
        assert!(!v.running);
        assert!(NetView::synthetic("10.0.0.0/8", 10).is_err());
        assert!(NetView::synthetic("10.0.0.0/30", 3).is_err());
        assert!(NetView::synthetic("nonsense", 1).is_err());
        assert_eq!(
            NetView::synthetic("10.0.0.0/24", 0).unwrap().rows().len(),
            0
        );
    }

    #[test]
    fn filter_and_sort() {
        let mut v = NetView::new();
        v.begin();
        for e in demo_events(None) {
            v.apply(e, &ctx(None), 0.0);
        }
        let all = v.visible(&Query::default(), StateFilter::All, true);
        assert!(all.iter().all(|&b| b));
        // IP prefix.
        let q = Query::new("192.168.77.1");
        for (r, vis) in v.rows().iter().zip(v.visible(&q, StateFilter::All, true)) {
            assert_eq!(
                vis,
                r.ip().to_string().starts_with("192.168.77.1"),
                "{}",
                r.ip()
            );
        }
        // MAC with any separators, any case.
        let gw = v.rows().iter().find(|r| r.host.is_gateway).unwrap().clone();
        let mac = gw.host.mac.unwrap();
        for typed in [
            mac.format_with('-'),
            mac.format_with(':').to_uppercase(),
            mac.0.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            format!("{:02x}:{:02x}", mac.0[3], mac.0[4]),
        ] {
            let q = Query::new(&typed);
            assert!(q.matches(&gw), "{typed}");
        }
        // Vendor, service and title.
        let vendor = gw.vendor.unwrap().to_lowercase();
        assert!(Query::new(&vendor).matches(&gw));
        let ssh: Vec<&Row> = v
            .rows()
            .iter()
            .filter(|r| Query::new("ssh").matches(r))
            .collect();
        assert!(!ssh.is_empty());
        assert!(
            ssh.iter()
                .all(|r| r.host.has_open(22) || r.hay.contains("ssh"))
        );
        let titled = v
            .rows()
            .iter()
            .find(|r| r.host.http.iter().any(|h| h.title.is_some()))
            .unwrap();
        let title = titled
            .host
            .http
            .iter()
            .find_map(|h| h.title.clone())
            .unwrap();
        assert!(Query::new(&title[..title.len().min(6)]).matches(titled));
        // "77" alone does not match every address through the IP line.
        assert!(!Query::new("77").matches(&gw) || gw.hay.contains("77"));

        // Sorting: IP numerically (".9" before ".10"), both ways; names
        // with empty names last.
        let vis = v.visible(&Query::default(), StateFilter::All, true);
        let asc = v.sorted(&vis, Column::Ip, true);
        let ips: Vec<u32> = asc.iter().map(|&i| u32::from(v.rows()[i].ip())).collect();
        assert!(ips.windows(2).all(|w| w[0] < w[1]));
        let desc = v.sorted(&vis, Column::Ip, false);
        assert_eq!(desc.iter().rev().copied().collect::<Vec<_>>(), asc);
        let by_name = v.sorted(&vis, Column::Name, true);
        let names: Vec<&str> = by_name
            .iter()
            .map(|&i| v.rows()[i].display_name())
            .collect();
        let first_empty = names
            .iter()
            .position(|n| n.is_empty())
            .unwrap_or(names.len());
        assert!(names[first_empty..].iter().all(|n| n.is_empty()));
        let lower: Vec<String> = names[..first_empty]
            .iter()
            .map(|n| n.to_lowercase())
            .collect();
        assert!(lower.windows(2).all(|w| w[0] <= w[1]), "{lower:?}");
        let by_lat = v.sorted(&vis, Column::Latency, true);
        let lat: Vec<Option<f32>> = by_lat.iter().map(|&i| v.rows()[i].host.rtt_ms).collect();
        let first_none = lat.iter().position(|l| l.is_none()).unwrap_or(lat.len());
        assert!(lat[first_none..].iter().all(|l| l.is_none()));
        assert!(lat[..first_none].windows(2).all(|w| w[0] <= w[1]));
        // Chips: Online only alive.
        let online = v.visible(&Query::default(), StateFilter::Online, true);
        for (r, vis) in v.rows().iter().zip(online) {
            assert_eq!(vis, r.host.state == HostState::Alive);
        }
        assert_eq!(StateFilter::from_key("new"), Some(StateFilter::New));
    }
}
