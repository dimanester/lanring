//! The application: state, frame loop and action handling.
//!
//! # Frame anatomy (RingScan's)
//!
//! 1. `raw_input_hook`: the test harness (if any) swaps in scripted input.
//! 2. Harness commands, finished shell calls and background queries, and
//!    the running scan's events ([`App::poll_job`]) are processed; then
//!    the keyboard shortcuts.
//! 3. Panels are drawn (toolbar, status bar, left panel, host table, ring).
//!    Widgets only return [`Action`]s.
//! 4. Actions are applied (scans, launches, known-store edits, dialogs).
//!
//! The view ([`NetView`]) changes only in step 2 and 4, and its serial
//! keys the filter and sort caches the table and the ring read in step 3.
//!
//! # Files
//!
//! * `mod.rs`: state, construction, shortcuts and the `eframe::App` loop;
//! * `scans.rs`: backends, starting scans and re-probes, events, the known
//!   store;
//! * `apply.rs`: executing actions (launches, copies, renames, exports);
//! * `ring_view.rs`: the ring area (the ring contract's app side);
//! * `scripting.rs`: harness commands and the JSON state dump;
//! * `tests.rs`: whole-frame tests of the real `App`, headless.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender};
use std::time::Instant;

use eframe::egui::{
    self, CentralPanel, Context, Frame, Key, Modifiers, Rect, Stroke, TextureHandle, Theme, Ui,
    ViewportCommand, pos2,
};
use lanring_core::known::KnownStore;
use lanring_engine::ScanPlan;
use lanring_engine::backend::Backend;
use lanring_engine::store::KnownFile;

use crate::actions::{Action, CopyWhat, MenuCaps, MenuTarget};
use crate::colors::KindGroup;
use crate::dialogs::{self, Answer, Confirm, ConfirmKind, Toasts};
use crate::harness::Harness;
use crate::hosts_table::{self, HostsTable};
use crate::i18n::Tr;
use crate::jobs::Slot;
use crate::model::{NetView, Query, StateFilter};
use crate::panels::{self, AdapterChoice, KnownNet, SettingsEdit};
use crate::platform::{self, ShellCall};
use crate::ring::RingState;
use crate::settings::{self, Column, Settings};
use crate::theme::{self, UiFont};

mod apply;
mod ring_view;
mod scans;
mod scripting;
#[cfg(test)]
mod tests;

use scans::{Confirmed, NetInfo, Running};

/// What the app was started with.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// `--demo` (`Some(false)`) or `--demo=wide` (`Some(true)`): the
    /// synthetic network through the simulator, nothing leaves the app.
    pub demo: Option<bool>,
    /// UI test script.
    pub script: Option<String>,
    /// Load and save settings even in script mode (to test persistence;
    /// scripted runs use a throwaway state file, see main.rs).
    pub keep_state: bool,
    /// `--live`: a scripted run gets the real backend (a development
    /// tool for checking the app on a real network). Its `scan` needs a
    /// non-empty exclude list; launchers and links are still only
    /// recorded.
    pub live: bool,
}

/// Rolling frame-time statistics for the harness log.
#[derive(Default)]
struct FrameStats {
    cpu_ms: Vec<f32>,
    interval_ms: Vec<f32>,
    last: Option<Instant>,
    count: u64,
}

impl FrameStats {
    const KEEP: usize = 600;

    fn push(&mut self, cpu: f32, start: Instant) {
        if let Some(last) = self.last {
            self.interval_ms.push((start - last).as_secs_f32() * 1000.0);
        }
        self.last = Some(start);
        self.cpu_ms.push(cpu);
        self.count += 1;
        for v in [&mut self.cpu_ms, &mut self.interval_ms] {
            if v.len() > Self::KEEP {
                v.drain(..v.len() - Self::KEEP);
            }
        }
    }

    fn summary(v: &[f32]) -> serde_json::Value {
        if v.is_empty() {
            return serde_json::Value::Null;
        }
        let mut s = v.to_vec();
        s.sort_by(f32::total_cmp);
        let avg = s.iter().sum::<f32>() / s.len() as f32;
        let p = |q: f32| s[((s.len() - 1) as f32 * q).round() as usize];
        serde_json::json!({
            "n": s.len(), "avg": avg, "p50": p(0.5), "p95": p(0.95), "max": s[s.len() - 1],
        })
    }
}

/// What the app counted in the harness's `idle` window: the frames drawn
/// (0 = no repaint loop) and the process CPU time used.
#[derive(Clone, Debug)]
struct IdleWindow {
    /// The frame count when it started.
    start_frame: u64,
    /// Process CPU time when it started.
    start_cpu: Option<std::time::Duration>,
    /// Frames drawn in the window (the wake-up frame that ends it not
    /// counted); set at its end.
    frames: Option<u64>,
    /// CPU milliseconds used in the window; set at its end.
    cpu_ms: Option<f64>,
    /// Its length in seconds.
    seconds: f64,
    /// Why frames were drawn in it (egui's repaint causes, `file:line
    /// reason`, at most 12 distinct ones).
    causes: Vec<String>,
}

/// Key of the filter cache: view serial, query, chip, "show offline".
type VisibleKey = (u64, String, StateFilter, bool);
/// Key of the sort cache: the filter key plus column and direction.
type OrderKey = (VisibleKey, Column, bool);

pub struct App {
    settings: Settings,
    script_mode: bool,
    /// Settings and egui memory are loaded and saved.
    persist: bool,
    os_uk: bool,
    ui_font: UiFont,
    clock: Instant,
    /// `--demo` (with `wide`).
    demo: Option<bool>,
    /// `--live` (see [`Options::live`]).
    live: bool,
    /// The harness's `idle` window (see `harness.rs`).
    idle: Option<IdleWindow>,
    backend: Option<Arc<dyn Backend>>,
    /// The real backend (also in `backend`), kept to give it the exclude
    /// list of every scan (`WinBackend::set_exclude`).
    win: Option<Arc<lanring_engine::WinBackend>>,
    job: Option<Running>,
    view: NetView,
    ring: RingState,
    table: HostsTable,
    known: KnownStore,
    known_file: Option<KnownFile>,
    adapters: Vec<AdapterChoice>,
    /// The automatic scan's plan (network card and range hint).
    auto_plan: Option<ScanPlan>,
    /// The adapter list and automatic plan, by adapter choice.
    net_info: Slot<Option<u64>, NetInfo>,
    /// The adapter choice whose query result was applied.
    net_info_applied: Option<Option<u64>>,
    scan_on_start_done: bool,
    selected: Option<Ipv4Addr>,
    ring_hover: Option<Ipv4Addr>,
    /// The host the open context menu is for (ring).
    context_target: Option<MenuTarget>,
    search_text: String,
    chip: StateFilter,
    focus_search: bool,
    visible_cache: Option<(VisibleKey, Arc<Vec<bool>>)>,
    order_cache: Option<(OrderKey, Arc<Vec<usize>>)>,
    confirm: Option<Confirm>,
    /// Confirmations given before the one now open (a range can need both).
    pending_confirmed: Confirmed,
    toasts: Toasts,
    support: crate::support::Support,
    about_open: bool,
    about_close: Option<Rect>,
    settings_edit: SettingsEdit,
    harness: Option<Harness>,
    frames: FrameStats,
    logo: Option<TextureHandle>,
    taskbar_icon_done: bool,
    actions: Vec<Action>,
    /// Text "copied" in script mode (the clipboard stays the user's).
    last_copied: Option<String>,
    /// Link "opened" in script mode.
    opened_url: Option<&'static str>,
    /// What a launcher would have run in script or demo mode.
    last_launch: Option<String>,
    /// Where the last export went.
    last_export: Option<PathBuf>,
    /// A save dialog running on its thread.
    export_rx: Option<Receiver<(Option<PathBuf>, String)>>,
    /// Button rects of this frame (harness `@btn:<name>`).
    probes: Vec<(&'static str, Rect)>,
    /// Rects recorded through `harness::probe` this frame (menus, popups,
    /// settings; `@btn:<name>` too).
    ui_probes: Vec<(String, Rect)>,
    ring_rect: Rect,
    /// Window title last sent to the OS.
    title: String,
    /// A popup (menu) was open when this frame started.
    popup_was_open: bool,
    shell_tx: Sender<(ShellCall, std::io::Result<()>)>,
    shell_rx: Receiver<(ShellCall, std::io::Result<()>)>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, opts: Options) -> App {
        let ctx = &cc.egui_ctx;
        let ui_font = theme::install(ctx);
        let script_mode = opts.script.is_some();
        let persist = !script_mode || opts.keep_state;
        let stored: Option<Settings> = if persist {
            cc.storage
                .and_then(|s| eframe::get_value::<Settings>(s, settings::KEY))
        } else {
            None
        };
        // The very first launch (no settings yet) never scans on its own:
        // the exclude list can be filled in before anything is sent.
        let first_launch = stored.is_none();
        let mut settings: Settings = stored
            .map(|mut s| {
                s.migrate();
                s
            })
            .unwrap_or_default();
        settings.sanitize();
        theme::apply_theme_pref(ctx, settings.theme);

        let mut toasts = Toasts::default();
        let harness = match opts.script.as_deref().map(Harness::parse) {
            Some(Ok(h)) => Some(h),
            Some(Err(e)) => {
                eprintln!("[lanring] bad script: {e}");
                toasts.error(format!("script: {e}"), 0.0);
                // Still run, but quit right away.
                Harness::parse("wait 0.5; quit").ok()
            }
            None => None,
        };
        let logo = {
            let px = crate::icon_art::render(64);
            let img = egui::ColorImage::from_rgba_unmultiplied([64, 64], &px);
            Some(ctx.load_texture("logo", img, egui::TextureOptions::LINEAR))
        };
        let (shell_tx, shell_rx) = std::sync::mpsc::channel();
        let mut app = App {
            os_uk: platform::ui_lang_ukrainian(),
            ui_font,
            clock: Instant::now(),
            demo: opts.demo,
            live: opts.live,
            idle: None,
            backend: None,
            win: None,
            job: None,
            view: NetView::new(),
            ring: RingState::default(),
            table: HostsTable::default(),
            known: KnownStore::new(),
            known_file: None,
            adapters: Vec::new(),
            auto_plan: None,
            net_info: Slot::default(),
            net_info_applied: None,
            scan_on_start_done: first_launch,
            selected: None,
            ring_hover: None,
            context_target: None,
            search_text: String::new(),
            chip: StateFilter::All,
            focus_search: false,
            visible_cache: None,
            order_cache: None,
            confirm: None,
            pending_confirmed: Confirmed::default(),
            toasts,
            support: crate::support::Support::default(),
            about_open: false,
            about_close: None,
            settings_edit: SettingsEdit::default(),
            harness,
            frames: FrameStats::default(),
            logo,
            taskbar_icon_done: false,
            actions: Vec::new(),
            last_copied: None,
            opened_url: None,
            last_launch: None,
            last_export: None,
            export_rx: None,
            probes: Vec::new(),
            ui_probes: Vec::new(),
            ring_rect: Rect::NOTHING,
            title: String::new(),
            popup_was_open: false,
            shell_tx,
            shell_rx,
            script_mode,
            persist,
            settings,
        };
        if app.harness.is_some() {
            crate::harness::enable_probes(ctx);
        }
        app.load_known();
        app.update_net_info(ctx);
        app
    }

    fn tr(&self) -> Tr {
        Tr::new(self.settings.lang(self.os_uk))
    }

    fn now(&self) -> f64 {
        self.clock.elapsed().as_secs_f64()
    }

    /// A full scan or a re-probe runs.
    fn scanning(&self) -> bool {
        self.job.is_some()
    }

    /// How unix times become the local dates shown: the machine's time
    /// zone, or none for demo data (screenshots stay independent of the
    /// machine).
    fn local_time_fn(&self) -> fn(i64) -> i64 {
        if self.demo() {
            |t| t
        } else {
            platform::local_time
        }
    }

    fn menu_caps(&self) -> MenuCaps {
        MenuCaps {
            can_reprobe: !self.scanning() && self.may_scan(),
            broadcast: self.view.network.as_ref().and_then(|n| n.net.broadcast()),
        }
    }

    /// A modal dialog is open: the global shortcuts stand down.
    fn modal_open(&self) -> bool {
        self.confirm.is_some() || self.support.open || self.about_open
    }

    // ----- filter and sort ----------------------------------------------

    fn visible_key(&self) -> VisibleKey {
        (
            self.view.serial(),
            self.search_text.trim().to_string(),
            self.chip,
            self.settings.show_offline,
        )
    }

    /// Which rows pass the filter (cached by the view's serial).
    fn visible(&mut self) -> Arc<Vec<bool>> {
        let key = self.visible_key();
        if let Some((k, v)) = &self.visible_cache
            && *k == key
        {
            return Arc::clone(v);
        }
        let v = Arc::new(self.view.visible(&Query::new(&key.1), key.2, key.3));
        self.visible_cache = Some((key, Arc::clone(&v)));
        v
    }

    /// The table's row order (cached).
    fn order(&mut self) -> Arc<Vec<usize>> {
        let key = (
            self.visible_key(),
            self.settings.sort,
            self.settings.sort_ascending,
        );
        if let Some((k, v)) = &self.order_cache
            && *k == key
        {
            return Arc::clone(v);
        }
        let vis = self.visible();
        let v = Arc::new(self.view.sorted(&vis, key.1, key.2));
        self.order_cache = Some((key, Arc::clone(&v)));
        v
    }

    /// Whether a filter (search text or chip) is active.
    fn filtering(&self) -> bool {
        !self.search_text.trim().is_empty() || self.chip != StateFilter::All
    }

    // ----- input --------------------------------------------------------

    /// The keyboard shortcuts of the window (SPEC.md §4.5): ↑/↓ move the
    /// selection in the table's order, Enter runs the default action, F2
    /// renames, Ctrl+C copies the IP, F5 scans again, Esc stops the scan
    /// or clears the selection, Ctrl+F goes to the search box.
    fn shortcuts(&mut self, ctx: &Context) {
        if self.modal_open() {
            return;
        }
        let typing = ctx.egui_wants_keyboard_input();
        let target = self.ring_hover.or(self.table.hovered).or(self.selected);
        let selected = self.selected;
        let scanning = self.scanning();
        let mut acts = Vec::new();
        let mut find = false;
        let mut step: i32 = 0;
        let mut escape = false;
        ctx.input_mut(|i| {
            if i.consume_key(Modifiers::COMMAND, Key::F) {
                find = true;
            }
            if typing {
                return;
            }
            if i.consume_key(Modifiers::NONE, Key::F5) {
                acts.push(Action::Scan);
            }
            if i.consume_key(Modifiers::NONE, Key::ArrowDown) {
                step = 1;
            }
            if i.consume_key(Modifiers::NONE, Key::ArrowUp) {
                step = -1;
            }
            if i.consume_key(Modifiers::NONE, Key::Enter) {
                acts.extend(selected.map(Action::Default));
            }
            if i.consume_key(Modifiers::NONE, Key::F2) {
                acts.extend(selected.map(Action::StartRename));
            }
            let copy_event = i.events.iter().any(|e| matches!(e, egui::Event::Copy));
            let copy_key = i.consume_key(Modifiers::COMMAND, Key::C);
            if copy_event || copy_key {
                acts.extend(target.map(|ip| Action::Copy(CopyWhat::Ip, ip)));
            }
            if i.consume_key(Modifiers::NONE, Key::Escape) {
                escape = true;
            }
        });
        if find {
            self.focus_search = true;
        }
        if escape {
            if scanning {
                acts.push(Action::Stop);
            } else {
                acts.push(Action::Select(None));
            }
        }
        if step != 0 {
            let order = self.order();
            let rows = self.view.rows();
            let pos = selected.and_then(|s| order.iter().position(|&i| rows[i].ip() == s));
            let next = match pos {
                None if step > 0 => order.first(),
                None => order.last(),
                Some(p) if step > 0 => order.get(p + 1).or(order.get(p)),
                Some(p) => order.get(p.saturating_sub(1)),
            };
            if let Some(&i) = next {
                acts.push(Action::Select(Some(rows[i].ip())));
            }
        }
        self.actions.extend(acts);
    }

    /// Kind groups in the view with their counts (the legend, in the
    /// groups' order), unknown last; this PC and the gateway have their own
    /// rows.
    fn legend_kinds(&self) -> Vec<(Option<KindGroup>, u32)> {
        let rows = self.view.rows();
        let count = |g: Option<KindGroup>| -> u32 {
            rows.iter()
                .filter(|r| !r.host.is_self && !r.host.is_gateway)
                .filter(|r| KindGroup::of(r.host.kind) == g)
                .count() as u32
        };
        KindGroup::ALL
            .into_iter()
            .map(Some)
            .chain(std::iter::once(None))
            .map(|g| (g, count(g)))
            .filter(|&(_, n)| n > 0)
            .collect()
    }

    /// The remembered networks for the left panel, latest first.
    fn known_networks(&self, tr: Tr) -> Vec<KnownNet> {
        let current = scans::known_network(&self.known, &self.view).map(|n| n.id.clone());
        let now = self.now_unix();
        let mut nets: Vec<&lanring_core::known::KnownNetwork> =
            self.known.networks.iter().collect();
        nets.sort_by_key(|n| std::cmp::Reverse(n.last_scan));
        nets.into_iter()
            .take(6)
            .map(|n| KnownNet {
                label: n.label.clone().unwrap_or_else(|| n.subnet.to_string()),
                subnet: n.subnet.to_string(),
                last_scan: tr.ago(now - n.last_scan),
                devices: n.devices.len(),
                current: current.as_deref() == Some(n.id.as_str()),
            })
            .collect()
    }

    fn set_taskbar_icon(&mut self, frame: &eframe::Frame) {
        if self.taskbar_icon_done {
            return;
        }
        self.taskbar_icon_done = true;
        #[cfg(windows)]
        if let Some(w) = frame.winit_window() {
            use winit::platform::windows::WindowExtWindows;
            let size = 64;
            let rgba = crate::icon_art::render(size);
            if let Ok(icon) = winit::window::Icon::from_rgba(rgba, size, size) {
                w.set_taskbar_icon(Some(icon));
            }
        }
        #[cfg(not(windows))]
        let _ = frame;
    }

    /// Finished background results: shell calls, the save dialog.
    fn poll_background(&mut self, ctx: &Context) {
        while let Ok((kind, result)) = self.shell_rx.try_recv() {
            if let Err(e) = result {
                let now = self.now();
                let msg = match kind {
                    ShellCall::OpenLink => self.tr().open_link_failed(e.raw_os_error()),
                    ShellCall::Launch => format!("{}: {e}", self.tr().s.toast_launch_failed),
                };
                self.toasts.error(msg, now);
            }
        }
        if let Some(rx) = &self.export_rx
            && let Ok((path, text)) = rx.try_recv()
        {
            self.export_rx = None;
            if let Some(p) = path {
                self.write_export(&p, &text);
            }
        }
        self.update_net_info(ctx);
        self.poll_job(ctx);
    }
}

impl eframe::App for App {
    fn raw_input_hook(&mut self, _ctx: &Context, raw: &mut egui::RawInput) {
        let now = self.now();
        // Ask the job directly: events are only applied in `ui`.
        let done = self.job.is_none();
        if let Some(h) = &mut self.harness {
            h.drive(raw, now, done);
        }
    }

    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) {
        let started = Instant::now();
        let ctx = ui.ctx().clone();
        self.set_taskbar_icon(frame);
        self.run_harness_cmds(&ctx);
        if let Some(h) = &self.harness {
            // The harness drives every frame, except in its `idle` window
            // (the app must rest on its own): then one wake-up at its end.
            match h.idle_left(self.now()) {
                Some(left) => {
                    ctx.request_repaint_after(
                        std::time::Duration::try_from_secs_f64(left)
                            .unwrap_or(std::time::Duration::from_secs(1)),
                    );
                    if let Some(w) = &mut self.idle
                        && w.frames.is_none()
                        && self.frames.count > w.start_frame
                        && w.causes.len() < 12
                    {
                        for c in ctx.repaint_causes() {
                            let c = format!("{c:?}");
                            if !w.causes.contains(&c) && w.causes.len() < 12 {
                                w.causes.push(c);
                            }
                        }
                    }
                }
                None => ctx.request_repaint(),
            }
        }
        self.poll_background(&ctx);
        if self.job.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        }
        let popup_open = egui::Popup::is_any_open(&ctx);
        // A click that closes a menu must not also select in the ring.
        self.popup_was_open = popup_open;
        if !popup_open {
            self.shortcuts(&ctx);
        }

        let tr = self.tr();
        let pal = theme::current(&ctx);
        let now = self.now();
        let before = self.settings.clone();
        self.probes.clear();

        // Toolbar.
        let tb_in = panels::ToolbarIn {
            tr,
            pal,
            scanning: self.scanning(),
            auto_range: self.auto_plan.as_ref().map(|p| p.range.to_string()),
            adapters: &self.adapters,
            focus_search: std::mem::take(&mut self.focus_search),
            can_export: !self.view.rows().is_empty(),
            crumb: self.ring_breadcrumb(),
        };
        let mut search_text = std::mem::take(&mut self.search_text);
        let mut settings = std::mem::take(&mut self.settings);
        let mut edit = std::mem::take(&mut self.settings_edit);
        let tb_out = egui::Panel::top("toolbar")
            .frame(
                Frame::new()
                    .fill(pal.side)
                    .inner_margin(egui::Margin::symmetric(8, 6)),
            )
            .show_separator_line(false)
            .show(ui, |ui| {
                panels::toolbar(ui, &tb_in, &mut search_text, &mut settings, &mut edit)
            })
            .inner;
        self.search_text = search_text;
        self.settings = settings;
        self.settings_edit = edit;
        self.actions.extend(tb_out.actions);
        self.probes.extend(tb_out.probes);

        // Status bar.
        let counts = self.view.counts();
        let shown = if self.filtering() {
            let vis = self.visible();
            Some((vis.iter().filter(|&&b| b).count(), vis.len()))
        } else {
            None
        };
        let st_in = panels::StatusIn {
            tr,
            pal,
            view: &self.view,
            counts,
            reprobe: match self.job.as_ref().map(|j| j.kind) {
                Some(scans::JobKind::Reprobe(ip)) => Some(ip),
                _ => None,
            },
            time: ctx.input(|i| i.time),
            elapsed: self.job.as_ref().map_or(0.0, |j| now - j.started),
            shown,
        };
        let mut settings = std::mem::take(&mut self.settings);
        let st_out = egui::Panel::bottom("status")
            .frame(
                Frame::new()
                    .fill(pal.side)
                    .inner_margin(egui::Margin::symmetric(12, 4)),
            )
            .show_separator_line(false)
            .exact_size(30.0)
            .show(ui, |ui| panels::status_bar(ui, &st_in, &mut settings))
            .inner;
        self.settings = settings;
        self.probes.extend(st_out.probes);

        let win_w = ctx.content_rect().width();
        // Left panel.
        if self.settings.left_panel {
            let card = self.net_card();
            let known = self.known_networks(tr);
            let kinds = self.legend_kinds();
            let left_in = panels::LeftIn {
                tr,
                pal,
                logo: self.logo.as_ref(),
                card: card.as_ref(),
                known: &known,
                counts,
                chip: self.chip,
                color_mode: self.settings.color_mode,
                kinds: &kinds,
                has_self: self.view.rows().iter().any(|r| r.host.is_self),
                has_gateway: self.view.rows().iter().any(|r| r.host.is_gateway),
            };
            let resp = egui::Panel::left("left")
                .frame(
                    Frame::new()
                        .fill(pal.side)
                        .inner_margin(egui::Margin::symmetric(10, 4)),
                )
                .show_separator_line(false)
                .resizable(true)
                .default_size(self.settings.left_width)
                .size_range(*settings::LEFT_WIDTH.start()..=(win_w * 0.24).clamp(200.0, 360.0))
                .show(ui, |ui| panels::left_panel(ui, &left_in));
            self.settings.left_width = resp.response.rect.width().round();
            let out = resp.inner;
            if let Some(c) = out.chip {
                self.chip = c;
            }
            self.actions.extend(out.actions);
            self.probes.extend(out.probes);
        }

        // The content layer (ring + table) on the window background: a
        // lighter surface with a rounded top-left corner and a hairline on
        // its top and left edges, as in Windows 11 apps.
        {
            let r = ui.available_rect_before_wrap();
            let p = ui.painter();
            p.rect_filled(
                r,
                egui::CornerRadius {
                    nw: 8,
                    ne: 0,
                    sw: 0,
                    se: 0,
                },
                pal.bg,
            );
            let (x, y) = (r.left() + 0.5, r.top() + 0.5);
            let mut pts = vec![pos2(x, r.bottom())];
            for k in 0..=8 {
                let a = std::f32::consts::FRAC_PI_2 * k as f32 / 8.0;
                pts.push(pos2(x + 8.0 - 8.0 * a.cos(), y + 8.0 - 8.0 * a.sin()));
            }
            pts.push(pos2(r.right(), y));
            p.add(egui::Shape::line(pts, Stroke::new(1.0, pal.layer_border)));
        }

        // Host table.
        if self.settings.right_panel {
            let order = self.order();
            let empty_text = if self.view.range.is_none() {
                tr.s.table_empty
            } else if self.filtering() {
                tr.s.table_no_match
            } else {
                tr.s.table_no_hosts
            };
            let inp = hosts_table::TableIn {
                view: &self.view,
                order: &order,
                tr,
                pal,
                color_mode: self.settings.color_mode,
                selected: self.selected,
                ring_hover: self.ring_hover,
                caps: self.menu_caps(),
                now: self.now_unix(),
                local_time: self.local_time_fn(),
                empty_text,
            };
            let mut settings = std::mem::take(&mut self.settings);
            let table = &mut self.table;
            let resp = egui::Panel::right("table")
                .frame(Frame::new().inner_margin(egui::Margin::symmetric(8, 4)))
                .resizable(true)
                .default_size(settings.table_width)
                .size_range(*settings::TABLE_WIDTH.start()..=(win_w * 0.45).clamp(360.0, 1200.0))
                .show(ui, |ui| table.ui(ui, &inp, &mut settings));
            settings.table_width = resp.response.rect.width().round();
            self.settings = settings;
            self.actions.extend(resp.inner);
        } else {
            self.table.hovered = None;
            self.table.row_rects.clear();
        }

        // Ring.
        CentralPanel::default()
            .frame(Frame::new())
            .show(ui, |ui| self.ring_ui(ui));

        // Dialogs and toasts.
        if let Some(mut c) = self.confirm.take() {
            match dialogs::show_confirm(&ctx, &mut c, tr, &pal) {
                Answer::Pending => self.confirm = Some(c),
                Answer::Cancel => self.pending_confirmed = Confirmed::default(),
                Answer::Confirm => self.confirmed(&ctx, c),
            }
        }
        let acts = self.support.show(&ctx, tr, &pal);
        self.actions.extend(acts);
        self.about_close = panels::about_dialog(&ctx, tr, &pal, &mut self.about_open);
        let area = self.ring_rect;
        self.toasts.show(&ctx, area, &pal, now);

        // Settings that need more than a redraw.
        if self.settings.theme != before.theme {
            theme::apply_theme_pref(&ctx, self.settings.theme);
        }
        self.settings.sanitize();
        if self.settings.flag_new != before.flag_new {
            self.reattach_known();
        }

        // Apply what the UI asked for.
        for a in std::mem::take(&mut self.actions) {
            self.apply(&ctx, a);
        }
        let title = match self.view.range {
            Some(r) => format!("{r} - LanRing"),
            None => "LanRing".to_string(),
        };
        if title != self.title {
            ctx.send_viewport_cmd(ViewportCommand::Title(title.clone()));
            self.title = title;
        }
        self.ui_probes = crate::harness::take_probes(&ctx);
        self.publish_probes();
        self.frames
            .push(started.elapsed().as_secs_f32() * 1000.0, started);
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        if self.persist {
            eframe::set_value(storage, settings::KEY, &self.settings);
        }
    }

    fn persist_egui_memory(&self) -> bool {
        self.persist
    }

    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        theme::pal(visuals.dark_mode).side.to_normalized_gamma_f32()
    }
}

impl App {
    /// A confirmed dialog: start the scan with the confirmation, or
    /// forget the device.
    fn confirmed(&mut self, ctx: &Context, c: Confirm) {
        match c.kind {
            ConfirmKind::PublicRange { .. } => {
                let mut ok = self.pending_confirmed;
                ok.public = true;
                self.start_scan(ctx, ok);
            }
            ConfirmKind::LargeRange { .. } => {
                let mut ok = self.pending_confirmed;
                ok.large = true;
                self.start_scan(ctx, ok);
            }
            ConfirmKind::Forget { ip, .. } => self.forget(ip),
        }
        if self.confirm.is_none() {
            self.pending_confirmed = Confirmed::default();
        }
    }
}

/// `Theme::Dark` for the harness log.
fn theme_name(ctx: &Context) -> &'static str {
    match ctx.theme() {
        Theme::Dark => "dark",
        Theme::Light => "light",
    }
}
