//! Scans: the backend, starting a scan or a re-probe (with the safety
//! confirmations), feeding the job's events into the [`NetView`], and the
//! known store (recording completed scans, saving edits).
//!
//! * **Backends.** `--demo` uses `SimBackend::demo_realtime` (the
//!   synthetic network, animated in about 3 s) with the in-memory demo
//!   known store; real scans use `WinBackend` and only ever start from
//!   the Scan button, F5 or "scan on start" (never on the very first
//!   launch, so the exclude list can be set before anything is sent).
//!   Scripted runs without `--demo` have no backend at all, so a script
//!   can never send a packet, unless it was started with `--live` (a
//!   development check on a real network; its `scan` needs an exclude
//!   list).
//! * **Safety rules** come from `lanring_engine::scan::plan`: a range that
//!   is not private and one larger than the usual limit are confirmed in
//!   a dialog first; loopback, multicast, reserved and oversized ranges
//!   are refused with a toast.
//! * **Known store.** A completed (not cancelled) full scan is recorded
//!   (`store::record_summary`) and, outside the demo, saved to
//!   `known.json` (`%TEMP%\lanring-dev\known.json` in scripted runs).
//!   Renames, "Mark as known", "Don't probe" and "Forget" save at once.

use std::net::Ipv4Addr;
use std::sync::Arc;

use eframe::egui::Context;
use lanring_core::Mac;
use lanring_core::addr::{RangeSpec, Scope};
use lanring_core::known::{KnownNetwork, KnownStore, NetworkIdentity};
use lanring_engine::backend::Adapter;
use lanring_engine::store::{self, KnownFile, LoadReport};
use lanring_engine::{
    Backend, ScanEvent, ScanJob, ScanPlan, ScanRequest, SimBackend, StartError, Target, WinBackend,
};

use super::App;
use crate::dialogs::{Confirm, ConfirmKind};
use crate::model::{KnownCtx, NetView};
use crate::panels::{AdapterChoice, NetCard};

/// Speed of the demo's simulated clock: its 7 s scan animates in ~3 s.
pub const DEMO_SPEED: f64 = 2.4;
/// The demo network's seed (the same one the screenshots use).
pub const DEMO_SEED: u64 = 7;

/// What a running job is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobKind {
    /// A scan of the range (or the adapter's network).
    Full,
    /// "Re-probe": one host again, without discovery.
    Reprobe(Ipv4Addr),
}

/// A running job.
pub struct Running {
    pub job: ScanJob,
    pub kind: JobKind,
    /// App time when it started.
    pub started: f64,
    /// Unix seconds when it started (export metadata).
    pub started_unix: i64,
}

/// Confirmations the user already gave for the scan being started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Confirmed {
    pub public: bool,
    pub large: bool,
}

/// What the background adapter query returns: the adapters and the plan
/// of an automatic scan (the network card and the range hint).
pub type NetInfo = (Vec<Adapter>, Option<ScanPlan>);

/// The known network a view belongs to: the one its last scan matched, or
/// the store's network for the view's adapter identity.
pub fn known_network<'a>(store: &'a KnownStore, view: &NetView) -> Option<&'a KnownNetwork> {
    if let Some(id) = &view.known_id
        && let Some(n) = store.network(id)
    {
        return Some(n);
    }
    let net = view.network.as_ref()?;
    let gateway_mac = net
        .gateway
        .and_then(|g| view.row(g))
        .and_then(|r| r.host.mac);
    let ident = NetworkIdentity {
        subnet: net.net,
        gateway_ip: net.gateway,
        gateway_mac,
        dns_suffix: (!net.dns_suffix.is_empty()).then(|| net.dns_suffix.clone()),
    };
    store.network_for(&ident)
}

/// The adapter picker's entries: ranked adapters first, gateway-less
/// virtual switches under "Other".
pub fn adapter_choices(list: &[Adapter]) -> Vec<AdapterChoice> {
    let mut out: Vec<AdapterChoice> = lanring_win::adapters::rank(list)
        .into_iter()
        .filter_map(|i| list.get(i))
        .filter(|a| a.oper_up && !a.ipv4.is_empty())
        .map(|a| AdapterChoice {
            luid: a.luid,
            name: a.friendly_name.clone(),
            medium: a.medium,
            ip: a.ipv4.first().copied(),
            other: a.is_vm_switch() && a.gateways.is_empty(),
        })
        .collect();
    out.sort_by_key(|a| a.other);
    out
}

impl App {
    /// The demo flag: synthetic data, nothing leaves the app.
    pub(super) fn demo(&self) -> bool {
        self.demo.is_some()
    }

    /// Whether this run may start scans: the demo, a normal run, or a
    /// `--live` script; never a plain scripted run.
    pub(super) fn may_scan(&self) -> bool {
        self.demo() || self.live || !self.script_mode
    }

    /// The backend for this run (see the module docs); `None` in scripted
    /// runs without `--demo` or `--live`.
    pub(super) fn backend(&mut self) -> Option<Arc<dyn Backend>> {
        if self.backend.is_none() {
            self.backend = match self.demo {
                Some(wide) => Some(Arc::new(SimBackend::demo_realtime(
                    DEMO_SEED, wide, DEMO_SPEED,
                ))),
                None if self.script_mode && !self.live => None,
                None => {
                    let win = Arc::new(WinBackend::new());
                    self.win = Some(win.clone());
                    Some(win)
                }
            };
        }
        self.backend.clone()
    }

    /// Loads the known store (demo: the synthetic one in memory).
    pub(super) fn load_known(&mut self) {
        if let Some(wide) = self.demo {
            let net = lanring_core::synth::demo_network(DEMO_SEED, wide);
            self.known = lanring_core::synth::demo_known_store(&net);
            return;
        }
        let file = if self.script_mode {
            Some(KnownFile::new(
                std::env::temp_dir()
                    .join("lanring-dev")
                    .join(store::FILE_NAME),
            ))
        } else {
            KnownFile::at_default()
        };
        let Some(file) = file else { return };
        let now = self.now();
        match file.load() {
            Ok((s, LoadReport::Corrupt { moved_to, .. })) => {
                self.known = s;
                let msg = self.tr().known_corrupt(&moved_to.display().to_string());
                self.toasts.error(msg, now);
            }
            Ok((s, _)) => self.known = s,
            Err(e) => {
                let msg = format!("{}: {e}", self.tr().s.toast_known_failed);
                self.toasts.error(msg, now);
            }
        }
        self.known_file = Some(file);
    }

    /// Saves the known store (no-op in the demo).
    pub(super) fn save_known(&mut self) {
        let Some(file) = &self.known_file else { return };
        if let Err(e) = file.save(&mut self.known) {
            let now = self.now();
            let msg = format!("{}: {e}", self.tr().s.toast_known_failed);
            self.toasts.error(msg, now);
        }
    }

    /// Unix seconds now (the demo's fixed time in `--demo`).
    pub(super) fn now_unix(&self) -> i64 {
        if self.demo() {
            lanring_core::synth::DEMO_NOW
        } else {
            store::now_unix()
        }
    }

    /// Re-matches every row against the known store.
    pub(super) fn reattach_known(&mut self) {
        let now = self.now_unix();
        let net = known_network(&self.known, &self.view);
        let ctx = KnownCtx {
            network: net,
            flag_new: self.settings.flag_new,
            now,
        };
        self.view.attach_known(&ctx);
    }

    /// Keeps the adapter list and the automatic plan up to date: a
    /// background query per adapter choice (`jobs::Slot`), applied once
    /// when it arrives.
    pub(super) fn update_net_info(&mut self, ctx: &Context) {
        let Some(backend) = self.backend() else {
            return;
        };
        let key = self.settings.adapter;
        self.net_info.ensure(ctx, key, move || -> NetInfo {
            let req = ScanRequest {
                target: match key {
                    Some(l) => Target::Adapter(l),
                    None => Target::Auto,
                },
                ..ScanRequest::default()
            };
            let adapters = backend.adapters().unwrap_or_default();
            let plan = lanring_engine::scan::plan(&*backend, &req).ok();
            (adapters, plan)
        });
        let fresh = self.net_info.current_key().copied();
        if fresh.is_some()
            && fresh != self.net_info_applied
            && let Some(info) = self.net_info.get().map(|i| (**i).clone())
        {
            self.net_info_applied = fresh;
            self.apply_net_info(info);
        }
    }

    fn apply_net_info(&mut self, (adapters, plan): NetInfo) {
        self.adapters = adapter_choices(&adapters);
        self.auto_plan = plan;
        if self.settings.adapter.is_some()
            && !adapters.is_empty()
            && !self
                .adapters
                .iter()
                .any(|a| Some(a.luid) == self.settings.adapter)
        {
            // The remembered adapter is gone: back to automatic.
            self.settings.adapter = None;
        }
        self.maybe_scan_on_start();
    }

    /// "Scan on start": once, outside the demo and scripts, only for a
    /// private range.
    fn maybe_scan_on_start(&mut self) {
        if self.scan_on_start_done || self.demo() || self.script_mode {
            return;
        }
        self.scan_on_start_done = true;
        if !self.settings.scan_on_start {
            return;
        }
        let private = self
            .auto_plan
            .as_ref()
            .is_some_and(|p| p.scope == Scope::Private);
        if private && self.settings.range.trim().is_empty() {
            self.actions.push(crate::actions::Action::Scan);
        }
    }

    /// The network card: the view's adapter, else the automatic plan's.
    pub(super) fn net_card(&self) -> Option<NetCard> {
        let info = self
            .view
            .network
            .as_ref()
            .or_else(|| self.auto_plan.as_ref().and_then(|p| p.network.as_ref()))?;
        let gw_row = info.gateway.and_then(|g| self.view.row(g));
        Some(NetCard {
            adapter: info.adapter.clone(),
            medium: info.medium,
            ip: info.ip,
            prefix: info.net.prefix(),
            mac: info.mac,
            gateway: info.gateway,
            gateway_vendor: gw_row.and_then(|r| r.vendor),
            gateway_mac: gw_row.and_then(|r| r.host.mac),
            dns: info.dns.clone(),
        })
    }

    /// The scan options of the settings, or `None` (with a toast) when
    /// the exclude list does not parse, or when a `--live` script has not
    /// set one: every way a live script can start a scan (`scan`, F5, the
    /// button, a re-probe) passes here.
    fn checked_options(&mut self) -> Option<lanring_engine::ScanOptions> {
        let tr = self.tr();
        let now = self.now();
        match self.settings.scan_options() {
            Err(e) => {
                self.toasts
                    .error(format!("{}: {e}", tr.s.toast_bad_exclude), now);
                None
            }
            Ok(o) if self.live && self.script_mode && o.exclude.is_empty() => {
                self.toasts.error(tr.s.toast_live_needs_exclude, now);
                if let Some(h) = &mut self.harness {
                    h.errors
                        .push("--live: no exclude list, no scan (`set exclude <list>`)".into());
                }
                None
            }
            Ok(o) => {
                // The backend's own rail below the pipeline's guard (as
                // `lanring-cli --exclude`): unicast to a listed address is
                // dropped even if a pipeline rule missed it.
                if let Some(win) = &self.win {
                    win.set_exclude(o.exclude.clone());
                }
                Some(o)
            }
        }
    }

    /// Whether the exclude list covers `ip`, or `mac` (else the MAC the
    /// view knows for `ip`): such a host gets nothing from the app, not
    /// even from a re-probe, Wake-on-LAN or a launcher (SPEC.md §4.5
    /// "Sensitive hosts"). A list that does not parse counts as covering
    /// every host (nothing is sent until it is fixed).
    pub(super) fn is_excluded(&self, ip: Option<Ipv4Addr>, mac: Option<Mac>) -> bool {
        let Ok(list) = self.settings.exclude_list() else {
            return true;
        };
        if list.is_empty() {
            return false;
        }
        let mac = mac.or_else(|| ip.and_then(|ip| self.view.row(ip)?.host.mac));
        ip.is_some_and(|ip| list.contains_ip(ip))
            || mac.is_some_and(|m| {
                list.contains_mac(m)
                    // A Wake-on-LAN target listed by its address.
                    || self
                        .view
                        .rows()
                        .iter()
                        .any(|r| r.host.mac == Some(m) && list.contains_ip(r.ip()))
            })
    }

    /// [`App::is_excluded`] with the toast that says why: true = refuse.
    pub(super) fn refuse_excluded(&mut self, ip: Option<Ipv4Addr>, mac: Option<Mac>) -> bool {
        if !self.is_excluded(ip, mac) {
            return false;
        }
        let tr = self.tr();
        let now = self.now();
        let msg = if self.settings.exclude_list().is_err() {
            tr.s.toast_bad_exclude
        } else {
            tr.s.toast_excluded
        };
        self.toasts.error(msg, now);
        true
    }

    /// The range field's text as a range (`None` = empty field = auto).
    pub(super) fn typed_range(&self) -> Result<Option<RangeSpec>, String> {
        let t = self.settings.range.trim();
        if t.is_empty() {
            return Ok(None);
        }
        t.parse::<RangeSpec>().map(Some).map_err(|e| e.to_string())
    }

    /// Starts a full scan (the Scan button, F5); asks first where the
    /// safety rules want a confirmation.
    pub(super) fn start_scan(&mut self, ctx: &Context, confirmed: Confirmed) {
        let tr = self.tr();
        let now = self.now();
        if self.job.is_some() {
            self.toasts.info(tr.s.toast_busy, now);
            return;
        }
        let Some(backend) = self.backend() else {
            self.toasts.error(tr.s.toast_script_no_scan, now);
            return;
        };
        let range = match self.typed_range() {
            Ok(r) => r,
            Err(e) => {
                self.toasts
                    .error(format!("{}: {e}", tr.s.toast_bad_range), now);
                return;
            }
        };
        let Some(mut opts) = self.checked_options() else {
            return;
        };
        opts.allow_public = confirmed.public;
        if confirmed.large {
            opts.max_hosts = lanring_engine::scan::HARD_MAX_HOSTS;
        }
        let req = ScanRequest {
            target: match (range, self.settings.adapter) {
                (Some(r), _) => Target::Range(r),
                (None, Some(l)) => Target::Adapter(l),
                (None, None) => Target::Auto,
            },
            adapter: self.settings.adapter,
            opts,
            known: Some(Arc::new(self.known.clone())),
        };
        let shown = self.settings.range.trim().to_string();
        let ctx2 = ctx.clone();
        let notify: Arc<dyn Fn() + Send + Sync> = Arc::new(move || ctx2.request_repaint());
        match ScanJob::start(backend, req, notify) {
            Ok(job) => {
                if self.view.range != Some(job.plan().range) {
                    self.ring.reset();
                    self.selected = None;
                }
                self.view.begin();
                self.job = Some(Running {
                    job,
                    kind: JobKind::Full,
                    started: now,
                    started_unix: self.now_unix(),
                });
            }
            Err(StartError::NeedsConfirmation(scope)) => {
                self.pending_confirmed = confirmed;
                self.confirm = Some(Confirm::new(ConfirmKind::PublicRange {
                    range: self.range_label(&shown),
                    scope,
                }));
            }
            Err(StartError::TooManyHosts {
                addresses, eta_ms, ..
            }) => {
                self.pending_confirmed = confirmed;
                self.confirm = Some(Confirm::new(ConfirmKind::LargeRange {
                    range: self.range_label(&shown),
                    addresses,
                    eta_ms,
                }));
            }
            Err(e) => {
                let msg = tr.start_error(&e);
                self.toasts.error(msg, now);
            }
        }
    }

    /// The typed range, or the automatic one, for a dialog.
    fn range_label(&self, typed: &str) -> String {
        if !typed.is_empty() {
            return typed.to_string();
        }
        self.auto_plan
            .as_ref()
            .map(|p| p.range.to_string())
            .unwrap_or_default()
    }

    /// "Re-probe": one host again without discovery (ports, names,
    /// titles).
    pub(super) fn start_reprobe(&mut self, ctx: &Context, ip: Ipv4Addr) {
        let tr = self.tr();
        let now = self.now();
        if self.job.is_some() {
            self.toasts.info(tr.s.toast_busy, now);
            return;
        }
        if self.refuse_excluded(Some(ip), None) {
            return;
        }
        let Some(backend) = self.backend() else {
            self.toasts.error(tr.s.toast_script_no_scan, now);
            return;
        };
        let Some(mut opts) = self.checked_options() else {
            return;
        };
        opts.discovery = false;
        // Whatever range the host is in was allowed by the scan that found
        // it (or is the demo's).
        opts.allow_public = true;
        let req = ScanRequest {
            target: Target::Range(RangeSpec::single(ip)),
            adapter: self.view.network.as_ref().map(|n| n.luid),
            opts,
            known: Some(Arc::new(self.known.clone())),
        };
        let ctx2 = ctx.clone();
        let notify: Arc<dyn Fn() + Send + Sync> = Arc::new(move || ctx2.request_repaint());
        match ScanJob::start(backend, req, notify) {
            Ok(job) => {
                self.job = Some(Running {
                    job,
                    kind: JobKind::Reprobe(ip),
                    started: now,
                    started_unix: self.now_unix(),
                });
            }
            Err(e) => {
                let msg = tr.start_error(&e);
                self.toasts.error(msg, now);
            }
        }
    }

    /// Stops the running job.
    pub(super) fn stop_scan(&mut self) {
        if let Some(r) = &self.job {
            r.job.cancel();
        }
    }

    /// Feeds the running job's events into the view; records a completed
    /// scan in the known store.
    pub(super) fn poll_job(&mut self, ctx: &Context) {
        let Some(running) = &self.job else { return };
        // Finished first: a thread that has ended sent all its events.
        let finished = running.job.is_finished();
        let events: Vec<ScanEvent> = running.job.try_iter().collect();
        let kind = running.kind;
        if events.is_empty() && !finished {
            return;
        }
        let time = self.now();
        let now_unix = self.now_unix();
        let mut done = None;
        for ev in events {
            if let ScanEvent::Done(s) = &ev {
                done = Some(s.clone());
            }
            let net = known_network(&self.known, &self.view);
            let kctx = KnownCtx {
                network: net,
                flag_new: self.settings.flag_new,
                now: now_unix,
            };
            match kind {
                JobKind::Full => self.view.apply(ev, &kctx, time),
                JobKind::Reprobe(ip) => self.view.apply_reprobe(ip, ev, &kctx, time),
            }
        }
        if let Some(summary) = done {
            if kind == JobKind::Full
                && let Some(outcome) = store::record_summary(&mut self.known, &summary, now_unix)
            {
                self.view.known_id = Some(outcome.network_id);
                self.save_known();
            }
            self.reattach_known();
            self.job = None;
            ctx.request_repaint();
        } else if finished {
            // The thread ended without a Done (not expected): let go.
            self.job = None;
            self.view.running = false;
        }
    }
}
