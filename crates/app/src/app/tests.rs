//! Whole-frame tests of the window: the real `App` on the demo network,
//! driven headless through `egui::Context::run_ui` (no GPU, no window).
//! Scans run on the simulator with instant virtual time.

use std::net::Ipv4Addr;
use std::sync::Arc;

use eframe::egui::{self, Context, Event, Key, Modifiers, Pos2, RawInput, Rect, vec2};
use lanring_core::host::HostState;
use lanring_engine::SimBackend;

use super::{App, Options};
use crate::actions::{Action, CopyWhat, ExportFormat};
use crate::platform::Launch;
use crate::settings::Column;

/// An `App` showing the demo network in a window of `size` points.
struct Rig {
    ctx: Context,
    /// The simulator behind the app's backend (network changes between
    /// scans, the command log).
    sim: Arc<SimBackend>,
    app: App,
    frame: eframe::Frame,
    size: egui::Vec2,
    time: f64,
    /// The repaint delay the last frame asked for (`Duration::MAX` = none).
    repaint: std::time::Duration,
}

impl Rig {
    fn new(w: f32, h: f32) -> Rig {
        let ctx = Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = App::new(
            &cc,
            Options {
                demo: Some(false),
                // Script mode: sandboxed state, no clipboard, no launches.
                script: Some("wait 600".into()),
                keep_state: false,
                live: false,
            },
        );
        // Instant virtual time instead of the animated demo clock.
        let sim = Arc::new(SimBackend::demo(super::scans::DEMO_SEED, false));
        app.backend = Some(sim.clone());
        let mut rig = Rig {
            ctx,
            sim,
            app,
            frame: eframe::Frame::_new_kittest(),
            size: vec2(w, h),
            time: 0.0,
            repaint: std::time::Duration::MAX,
        };
        // The adapter query runs on a thread.
        let started = std::time::Instant::now();
        while rig.app.auto_plan.is_none() && started.elapsed().as_secs() < 10 {
            rig.frames(1);
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        rig.frames(2);
        rig
    }

    /// Runs one frame with `events`; returns the text it put on the
    /// clipboard, if any.
    fn step(&mut self, events: Vec<Event>) -> Option<String> {
        self.time += 0.1;
        let raw = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.size)),
            time: Some(self.time),
            events,
            ..RawInput::default()
        };
        let Rig {
            ctx, app, frame, ..
        } = self;
        let mut out = ctx.run_ui(raw, |ui| eframe::App::ui(app, ui, frame));
        out.textures_delta.clear();
        self.repaint = out
            .viewport_output
            .values()
            .map(|v| v.repaint_delay)
            .min()
            .unwrap_or(std::time::Duration::MAX);
        out.platform_output
            .commands
            .into_iter()
            .find_map(|c| match c {
                egui::OutputCommand::CopyText(t) => Some(t),
                _ => None,
            })
    }

    fn frames(&mut self, n: usize) {
        for _ in 0..n {
            self.step(Vec::new());
        }
    }

    fn act(&mut self, a: Action) {
        self.app.actions.push(a);
        self.frames(2);
    }

    /// Runs the demo scan to its end.
    fn scan(&mut self) {
        self.act(Action::Scan);
        let started = std::time::Instant::now();
        while self.app.job.is_some() {
            assert!(started.elapsed().as_secs() < 30, "scan did not finish");
            std::thread::sleep(std::time::Duration::from_millis(5));
            self.frames(1);
        }
        self.frames(2);
    }

    fn key(&mut self, k: Key, m: Modifiers) -> Option<String> {
        let c = self.step(vec![key(k, m)]);
        self.frames(1);
        c
    }

    fn probe(&self, name: &str) -> Option<Rect> {
        self.app
            .probes
            .iter()
            .chain(self.app.support.probes.iter())
            .find(|(k, _)| *k == name)
            .map(|&(_, r)| r)
            .or_else(|| {
                self.app
                    .ui_probes
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|&(_, r)| r)
            })
    }

    /// A click (press and release over two frames) at `p`.
    fn click(&mut self, p: Pos2, button: egui::PointerButton) {
        let ev = |pressed| Event::PointerButton {
            pos: p,
            button,
            pressed,
            modifiers: Modifiers::NONE,
        };
        self.step(vec![Event::PointerMoved(p)]);
        self.step(vec![ev(true)]);
        self.step(vec![ev(false)]);
        self.frames(2);
    }
}

fn key(key: Key, modifiers: Modifiers) -> Event {
    Event::Key {
        key,
        physical_key: Some(key),
        pressed: true,
        repeat: false,
        modifiers,
    }
}

fn screen(rig: &Rig) -> Rect {
    Rect::from_min_size(Pos2::ZERO, rig.size)
}

#[test]
fn the_demo_scan_fills_the_view_and_the_known_store() {
    let mut rig = Rig::new(1360.0, 840.0);
    assert!(rig.app.view.rows().is_empty());
    assert_eq!(
        rig.app
            .auto_plan
            .as_ref()
            .map(|p| p.range.to_string())
            .as_deref(),
        Some("192.168.77.0/24")
    );
    assert!(rig.app.net_card().is_some(), "the card shows before a scan");
    rig.scan();
    let order = rig.app.order();
    let v = &rig.app.view;
    let c = v.counts();
    assert!(c.online >= 30, "{c:?}");
    assert_eq!(c.offline, 2, "the demo store's two offline devices");
    assert!(c.new >= 1);
    assert!(v.known_id.is_some());
    assert!(v.finished.is_some_and(|f| !f.cancelled));
    // The table is sorted by IP by default and shows every row.
    let ips: Vec<u32> = order.iter().map(|&i| u32::from(v.rows()[i].ip())).collect();
    assert!(ips.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(ips.len(), v.rows().len());
    assert!(!rig.app.table.row_rects.is_empty(), "rows were drawn");
    // The gateway card has the vendor now.
    let card = rig.app.net_card().unwrap();
    assert!(card.gateway_vendor.is_some());
    assert!(rig.app.title.starts_with("192.168.77.0/24"));
}

#[test]
fn keyboard_moves_selects_renames_and_copies() {
    let mut rig = Rig::new(1360.0, 840.0);
    rig.scan();
    let order = rig.app.order();
    let first = rig.app.view.rows()[order[0]].ip();
    let second = rig.app.view.rows()[order[1]].ip();
    rig.key(Key::ArrowDown, Modifiers::NONE);
    assert_eq!(rig.app.selected, Some(first));
    rig.key(Key::ArrowDown, Modifiers::NONE);
    assert_eq!(rig.app.selected, Some(second));
    rig.key(Key::ArrowUp, Modifiers::NONE);
    assert_eq!(rig.app.selected, Some(first));
    // Ctrl+C copies the IP (to the log in script mode).
    rig.key(Key::C, Modifiers::COMMAND);
    assert_eq!(
        rig.app.last_copied.as_deref(),
        Some(first.to_string().as_str())
    );
    // F2 edits the custom name inline; Enter saves it to the store.
    rig.key(Key::F2, Modifiers::NONE);
    assert_eq!(rig.app.table.editing.as_ref().map(|e| e.0), Some(first));
    rig.frames(1);
    rig.step(vec![Event::Text("Core router".into())]);
    rig.key(Key::Enter, Modifiers::NONE);
    rig.frames(1);
    assert!(rig.app.table.editing.is_none());
    let r = rig.app.view.row(first).unwrap();
    assert_eq!(r.custom.as_deref(), Some("Core router"));
    assert_eq!(r.display_name(), "Core router");
    // Esc clears the selection when no scan runs.
    rig.key(Key::Escape, Modifiers::NONE);
    assert_eq!(rig.app.selected, None);
}

#[test]
fn shortcuts_stand_down_while_a_dialog_is_open() {
    let mut rig = Rig::new(1360.0, 840.0);
    rig.scan();
    let ip = rig.app.view.rows()[0].ip();
    rig.act(Action::Select(Some(ip)));
    rig.act(Action::ShowSupport);
    assert!(rig.app.support.open);
    rig.step(vec![
        key(Key::ArrowDown, Modifiers::NONE),
        key(Key::F5, Modifiers::NONE),
        key(Key::F2, Modifiers::NONE),
        Event::Copy,
    ]);
    rig.frames(2);
    assert_eq!(rig.app.selected, Some(ip));
    assert!(rig.app.job.is_none(), "F5 scanned behind the dialog");
    assert!(rig.app.table.editing.is_none());
    assert_eq!(rig.app.last_copied, None);
    // Esc closes the dialog only.
    rig.key(Key::Escape, Modifiers::NONE);
    rig.frames(1);
    assert!(!rig.app.support.open);
    assert_eq!(rig.app.selected, Some(ip));
}

/// The Support dialog and its buttons fit the minimum window (820 x 560)
/// and full HD.
#[test]
fn support_dialog_fits_the_window() {
    for (w, h) in [(820.0, 560.0), (1360.0, 840.0), (1920.0, 1080.0)] {
        let mut rig = Rig::new(w, h);
        rig.act(Action::ShowSupport);
        rig.frames(2);
        let dialog = rig.app.support.rect.expect("dialog drawn");
        assert!(screen(&rig).contains_rect(dialog), "{w}x{h}: {dialog:?}");
        for name in ["jar", "copy-usdt", "copy-btc", "donate-page", "close"] {
            let r = rig
                .probe(name)
                .unwrap_or_else(|| panic!("{w}x{h}: no {name}"));
            assert!(dialog.contains_rect(r), "{w}x{h}: {name}");
        }
    }
}

/// At the minimum window size the toolbar, the panels and the status bar
/// keep their controls on screen.
#[test]
fn the_minimum_window_keeps_everything_on_screen() {
    let mut rig = Rig::new(820.0, 560.0);
    rig.scan();
    rig.frames(2);
    let s = screen(&rig);
    for name in [
        "scan",
        "settings",
        "export",
        "adapter",
        "support",
        "chip-all",
        "chip-offline",
    ] {
        let r = rig.probe(name).unwrap_or_else(|| panic!("no {name}"));
        assert!(s.contains_rect(r), "{name}: {r:?}");
    }
    let ring = rig.app.ring_rect;
    assert!(ring.width() > 220.0 && ring.height() > 400.0, "{ring:?}");
}

#[test]
fn launchers_only_record_in_demo_and_script_runs() {
    let mut rig = Rig::new(1360.0, 840.0);
    rig.scan();
    let ip = Ipv4Addr::new(192, 168, 77, 1);
    rig.act(Action::Launch(Launch::Rdp(ip)));
    assert_eq!(
        rig.app.last_launch.as_deref(),
        Some("mstsc.exe /v:192.168.77.1")
    );
    // The default action of a host with a web page opens it.
    let web = rig
        .app
        .view
        .rows()
        .iter()
        .find(|r| !r.web_ports().is_empty())
        .map(|r| (r.ip(), r.web_ports()[0]))
        .unwrap();
    rig.act(Action::Default(web.0));
    let want = Launch::Web {
        ip: web.0,
        port: web.1.0,
        tls: web.1.1,
    }
    .describe();
    assert_eq!(rig.app.last_launch.as_deref(), Some(want.as_str()));
    // Copy the MAC of the gateway.
    rig.act(Action::Copy(CopyWhat::Mac, ip));
    assert!(
        rig.app
            .last_copied
            .as_deref()
            .is_some_and(|m| m.len() == 17)
    );
}

#[test]
fn known_store_edits_apply_to_the_view() {
    let mut rig = Rig::new(1360.0, 840.0);
    rig.scan();
    let new_ip = rig
        .app
        .view
        .rows()
        .iter()
        .find(|r| r.new)
        .map(|r| r.ip())
        .expect("a new device");
    rig.act(Action::MarkKnown(new_ip));
    assert!(!rig.app.view.row(new_ip).unwrap().new);
    rig.act(Action::MarkAllKnown);
    assert_eq!(rig.app.view.counts().new, 0);
    rig.act(Action::SetNoProbe(new_ip, true));
    assert!(rig.app.view.row(new_ip).unwrap().no_probe);
    // Forgetting an offline device removes its row.
    let offline = rig
        .app
        .view
        .rows()
        .iter()
        .find(|r| r.host.state == HostState::OfflineKnown)
        .map(|r| r.ip())
        .unwrap();
    rig.act(Action::AskForget(offline));
    assert!(rig.app.confirm.is_some());
    rig.app.confirm = None;
    rig.app.forget(offline);
    rig.frames(1);
    assert!(rig.app.view.row(offline).is_none());
    assert_eq!(rig.app.view.counts().offline, 1);
}

#[test]
fn filter_chips_columns_and_export() {
    let mut rig = Rig::new(1360.0, 840.0);
    rig.scan();
    rig.app.search_text = "192.168.77.1".into();
    rig.frames(2);
    let order = rig.app.order();
    assert!(!order.is_empty());
    assert!(order.iter().all(|&i| {
        rig.app.view.rows()[i]
            .ip()
            .to_string()
            .starts_with("192.168.77.1")
    }));
    rig.app.search_text.clear();
    rig.app.chip = crate::model::StateFilter::Offline;
    rig.frames(1);
    assert_eq!(rig.app.order().len(), 2);
    rig.app.chip = crate::model::StateFilter::All;
    // Hiding the offline devices hides their rows.
    rig.app.settings.show_offline = false;
    rig.frames(1);
    let n = rig.app.order().len();
    assert_eq!(n, rig.app.view.rows().len() - 2);
    rig.app.settings.show_offline = true;
    // Sort by latency, then hide a column.
    rig.app.settings.sort = Column::Latency;
    rig.frames(1);
    rig.app.settings.set_column(Column::Mac, false);
    rig.frames(1);
    assert!(!rig.app.settings.column_visible(Column::Mac));
    // Export (script mode: straight to a file).
    let name = format!("lanring-test-{}.csv", std::process::id());
    rig.app.export_to(std::path::Path::new(&name));
    let path = rig.app.last_export.clone().expect("exported");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with(lanring_core::export::CSV_HEADER));
    assert_eq!(text.lines().count(), rig.app.view.rows().len() + 1);
    std::fs::remove_file(&path).unwrap();
    let json = rig.app.export_text(ExportFormat::Json);
    assert!(json.contains("\"schema\": 1"));
}

#[test]
fn script_runs_without_demo_never_scan() {
    let ctx = Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut app = App::new(
        &cc,
        Options {
            demo: None,
            script: Some("wait 600".into()),
            keep_state: false,
            live: false,
        },
    );
    assert!(app.backend().is_none());
    app.start_scan(&ctx, super::scans::Confirmed::default());
    assert!(app.job.is_none());
    assert!(!app.toasts.items.is_empty());
}

/// At rest (scan done, pointer away, no toasts) the window asks for no
/// repaint at all: the CPU stays idle.
#[test]
fn the_window_rests_after_a_scan() {
    let mut rig = Rig::new(1360.0, 840.0);
    // Without the harness (it repaints every frame to drive its script).
    rig.app.harness = None;
    rig.scan();
    // Let the toasts, pulses, the radar's fade and egui's own animations
    // run out: the app's clock is real time, egui's is virtual (0.1 s per
    // frame).
    std::thread::sleep(std::time::Duration::from_millis(700));
    rig.frames(120);
    assert!(rig.app.toasts.items.is_empty(), "toasts still shown");
    rig.frames(2);
    assert!(
        rig.repaint > std::time::Duration::from_secs(5),
        "repaint requested at rest: {:?} {:?}",
        rig.repaint,
        rig.ctx.repaint_causes()
    );
    // The same with the pointer over the ring and over the table.
    for p in [rig.app.ring_rect.center(), Pos2::new(1000.0, 200.0)] {
        rig.step(vec![Event::PointerMoved(p)]);
        std::thread::sleep(std::time::Duration::from_millis(400));
        rig.frames(40);
        assert!(
            rig.repaint > std::time::Duration::from_secs(5),
            "repaint requested with the pointer at {p:?}: {:?}",
            rig.repaint
        );
    }
}

/// Odd sizes and data never panic: every window size down to the minimum,
/// both themes and languages, a filter that matches nothing, and the
/// pointer swept over the whole window.
#[test]
fn odd_sizes_filters_and_a_pointer_sweep_never_panic() {
    let mut rig = Rig::new(820.0, 560.0);
    rig.frames(2);
    rig.scan();
    for (w, h) in [(820.0, 560.0), (1024.0, 600.0), (1920.0, 1080.0)] {
        rig.size = vec2(w, h);
        for dark in [false, true] {
            rig.ctx.set_theme(if dark {
                egui::Theme::Dark
            } else {
                egui::Theme::Light
            });
            rig.app.settings.language = if dark {
                crate::settings::LangPref::Uk
            } else {
                crate::settings::LangPref::En
            };
            rig.frames(2);
            let mut y = 4.0;
            while y < h {
                let mut x = 4.0;
                while x < w {
                    rig.step(vec![Event::PointerMoved(Pos2::new(x, y))]);
                    x += 37.0;
                }
                y += 41.0;
            }
        }
    }
    rig.app.search_text = "no-such-host-\u{5d0}\u{5d1}".into();
    rig.frames(2);
    assert!(rig.app.order().is_empty());
    rig.app.search_text.clear();
    rig.app.chip = crate::model::StateFilter::New;
    rig.act(Action::MarkAllKnown);
    assert!(rig.app.order().is_empty(), "no new devices left");
}

/// Menus, popups and settings publish harness probes: the host menu opens
/// on a right click on a row, its entries are `@btn:menu-<name>`, and a
/// click on one runs it (only recorded here).
#[test]
fn menus_and_settings_publish_probes() {
    let mut rig = Rig::new(1360.0, 840.0);
    rig.scan();
    let row = rig
        .app
        .table
        .row_rects
        .iter()
        .find(|(ip, _)| *ip == Ipv4Addr::new(192, 168, 77, 1))
        .map(|&(_, r)| r)
        .expect("the gateway's row");
    rig.click(row.center(), egui::PointerButton::Secondary);
    for name in [
        "menu-web",
        "menu-ping",
        "menu-copy",
        "menu-no-probe",
        "menu-forget",
    ] {
        assert!(rig.probe(name).is_some(), "no {name}");
    }
    let ping = rig.probe("menu-ping").unwrap();
    rig.click(ping.center(), egui::PointerButton::Primary);
    assert_eq!(
        rig.app.last_launch.as_deref(),
        Some("PING.EXE -t 192.168.77.1 (new console)")
    );
    // The settings popup: language, theme, toggles, Reset.
    let gear = rig.probe("settings").unwrap();
    rig.click(gear.center(), egui::PointerButton::Primary);
    for name in [
        "lang-uk",
        "theme-dark",
        "set-probe-ports",
        "ports-reset",
        "colors-1",
    ] {
        assert!(rig.probe(name).is_some(), "no {name}");
    }
    let uk = rig.probe("lang-uk").unwrap();
    rig.click(uk.center(), egui::PointerButton::Primary);
    assert_eq!(rig.app.settings.language, crate::settings::LangPref::Uk);
}

// ---------------------------------------------------------------------------
// M4: live flows (rescan merge, the known store on disk, settings, WoL,
// confirmations, Esc, the adapter picker, --live).
// ---------------------------------------------------------------------------

impl Rig {
    /// Points the known store at a real file in a scratch directory (the
    /// demo keeps it in memory) and returns its path.
    fn known_file(&mut self, name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("lanring-app-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let path = dir.join("known.json");
        self.app.known_file = Some(lanring_engine::store::KnownFile::new(&path));
        path
    }

    /// Waits for the running job (a scan started by a key or an action).
    fn finish_job(&mut self) {
        let started = std::time::Instant::now();
        while self.app.job.is_some() {
            assert!(started.elapsed().as_secs() < 30, "job did not finish");
            std::thread::sleep(std::time::Duration::from_millis(5));
            self.frames(1);
        }
        self.frames(2);
    }
}

/// The known store as written to disk.
fn on_disk(path: &std::path::Path) -> lanring_core::known::KnownStore {
    lanring_engine::store::KnownFile::new(path)
        .load()
        .expect("known.json loads")
        .0
}

/// The stored device of a view row.
fn stored<'a>(
    store: &'a lanring_core::known::KnownStore,
    rig: &Rig,
    ip: Ipv4Addr,
) -> Option<&'a lanring_core::known::KnownDevice> {
    let id = rig.app.view.known_id.clone()?;
    let host = &rig.app.view.row(ip)?.host;
    store.network(&id)?.find_host(host)
}

/// F5 rescans and merges: a device that left becomes `OfflineKnown`, one
/// that joined is new; "Mark as known", "Mark all known", a rename and
/// "Forget" reach known.json at once.
#[test]
fn rescan_merge_and_known_store_edits_persist() {
    let mut rig = Rig::new(1360.0, 840.0);
    let path = rig.known_file("flows");
    rig.scan();
    let first = on_disk(&path);
    assert_eq!(first.networks.len(), 1, "the completed scan was saved");
    let rows0 = rig.app.view.rows().len();

    // One stored device leaves, a device never seen joins.
    let leaving = rig
        .app
        .view
        .rows()
        .iter()
        .find(|r| r.key.is_some() && !r.host.is_self && !r.host.is_gateway && !r.new)
        .map(|r| r.ip())
        .expect("a stored device");
    let joining = Ipv4Addr::new(192, 168, 77, 222);
    assert!(rig.app.view.row(joining).is_none());
    // A fresh simulator of the changed network: the first one's neighbor
    // table would still list the device that left as Reachable (Windows
    // ages such entries to Stale within a minute).
    let mut n = rig.sim.network();
    let mut h = n
        .hosts
        .values()
        .find(|h| !h.profile.is_self && !h.profile.is_gateway && h.profile.ssdp.is_none())
        .cloned()
        .expect("a host to copy");
    n.hosts.remove(&leaving);
    h.profile.ip = joining;
    h.profile.mac = "02:00:5e:10:77:de".parse().unwrap();
    h.cached = None;
    n.hosts.insert(joining, h);
    rig.sim = Arc::new(SimBackend::new(
        n,
        lanring_engine::sim::SimOptions::default(),
    ));
    rig.app.backend = Some(rig.sim.clone());
    rig.key(Key::F5, Modifiers::NONE);
    assert!(rig.app.job.is_some(), "F5 started the rescan");
    // During the rescan the rows stay: the view merges by IP.
    assert!(rig.app.view.rows().len() >= rows0 - 1);
    rig.finish_job();
    let v = &rig.app.view;
    assert_eq!(
        v.row(leaving).map(|r| r.host.state),
        Some(HostState::OfflineKnown)
    );
    let j = v.row(joining).expect("the new device has a row");
    assert!(j.new && j.key.is_some());
    let new_before = v.counts().new;
    assert!(
        new_before >= 2,
        "the demo's new devices plus the joined one"
    );

    // Mark as known: in the view and on disk.
    rig.act(Action::MarkKnown(joining));
    assert!(!rig.app.view.row(joining).unwrap().new);
    assert_eq!(rig.app.view.counts().new, new_before - 1);
    let disk = on_disk(&path);
    assert!(stored(&disk, &rig, joining).expect("stored").acknowledged);

    // Rename (Enter in the inline edit commits an Action::Rename).
    rig.act(Action::Rename(joining, Some("Printer upstairs".into())));
    assert_eq!(
        rig.app.view.row(joining).unwrap().display_name(),
        "Printer upstairs"
    );
    let disk = on_disk(&path);
    assert_eq!(
        stored(&disk, &rig, joining).and_then(|d| d.custom_name.as_deref()),
        Some("Printer upstairs")
    );
    // Clearing the name.
    rig.act(Action::Rename(joining, None));
    assert!(
        stored(&on_disk(&path), &rig, joining)
            .unwrap()
            .custom_name
            .is_none()
    );

    // Don't probe.
    rig.act(Action::SetNoProbe(joining, true));
    assert!(stored(&on_disk(&path), &rig, joining).unwrap().no_probe);

    // Mark all known.
    rig.act(Action::MarkAllKnown);
    assert_eq!(rig.app.view.counts().new, 0);
    let disk = on_disk(&path);
    let id = rig.app.view.known_id.clone().unwrap();
    assert_eq!(disk.network(&id).unwrap().new_count(), 0);

    // Forget the device that left: confirmed, its row goes, and so does
    // the stored device.
    let devices = disk.network(&id).unwrap().devices.len();
    rig.act(Action::AskForget(leaving));
    let ok = rig.app.confirm.as_ref().expect("asks first").clone();
    rig.app.confirm = None;
    rig.app.confirmed(&rig.ctx.clone(), ok);
    rig.frames(1);
    assert!(rig.app.view.row(leaving).is_none());
    let disk = on_disk(&path);
    assert_eq!(disk.network(&id).unwrap().devices.len(), devices - 1);

    // A third scan keeps all of it: the joined device stays known,
    // renamed edits stay, nothing is new.
    rig.scan();
    assert_eq!(rig.app.view.counts().new, 0);
    assert!(
        rig.app.view.row(leaving).is_none(),
        "forgotten stays forgotten"
    );
    assert!(rig.app.view.row(joining).unwrap().no_probe);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// Port, name and gentle settings apply to the next scan (the
/// simulator's command log tells what was sent).
#[test]
fn settings_take_effect_on_the_next_scan() {
    use lanring_engine::Cmd;
    let mut rig = Rig::new(1360.0, 840.0);
    rig.scan();
    let count = |log: &[lanring_engine::sim::LoggedCmd]| {
        let tcp = log
            .iter()
            .filter(|c| matches!(c.cmd, Cmd::Tcp { .. }))
            .count();
        let ptr = log
            .iter()
            .filter(|c| matches!(c.cmd, Cmd::Ptr { .. }))
            .count();
        let udp = log
            .iter()
            .filter(|c| matches!(c.cmd, Cmd::Udp { .. }))
            .count();
        let tcp_22 = log
            .iter()
            .filter(|c| matches!(c.cmd, Cmd::Tcp { port: 22, .. }))
            .count();
        (tcp, ptr, udp, tcp_22)
    };
    let first = rig.sim.cmd_log();
    let (tcp, ptr, udp, _) = count(&first);
    assert!(
        tcp > 0 && ptr > 0 && udp > 0,
        "defaults probe ports and names"
    );
    // Only port 80, no names.
    rig.app.settings.ports = vec![80];
    rig.app.settings.names = false;
    rig.app.settings.gentle = true;
    rig.scan();
    let log = rig.sim.cmd_log();
    let (tcp2, ptr2, udp2, ssh2) = count(&log[first.len()..]);
    assert!(tcp2 > 0, "port 80 is still probed");
    assert_eq!(ssh2, 0, "port 22 left the list");
    assert_eq!(
        (ptr2, udp2),
        (0, 0),
        "names off: no PTR, no NBSTAT/mDNS/SSDP"
    );
    // Ports off altogether.
    rig.app.settings.probe_ports = false;
    let before = rig.sim.cmd_log().len();
    rig.scan();
    let log = rig.sim.cmd_log();
    assert_eq!(count(&log[before..]).0, 0, "probe ports off: no TCP");
    // An exclude typed in the settings: nothing at all to that host.
    let ex = Ipv4Addr::new(192, 168, 77, 1);
    rig.app.settings.exclude = ex.to_string();
    let before = rig.sim.cmd_log().len();
    rig.scan();
    let to_ex = lanring_engine::sim::unicast_recipients(&rig.sim.cmd_log()[before..]);
    assert!(!to_ex.contains(&ex), "the excluded host got a packet");
}

/// Wake-on-LAN goes to the network's directed broadcast; in the demo and
/// in scripts it is only recorded.
#[test]
fn wake_on_lan_targets_the_directed_broadcast() {
    let mut rig = Rig::new(1360.0, 840.0);
    rig.scan();
    let caps = rig.app.menu_caps();
    assert_eq!(caps.broadcast, Some(Ipv4Addr::new(192, 168, 77, 255)));
    let r = rig
        .app
        .view
        .rows()
        .iter()
        .find(|r| !r.host.is_self && r.host.mac.is_some_and(|m| m.is_device()))
        .unwrap();
    let mac = r.host.mac.unwrap();
    rig.act(Action::Launch(Launch::Wake {
        mac,
        broadcast: caps.broadcast.unwrap(),
    }));
    let l = rig.app.last_launch.clone().unwrap();
    assert!(
        l.starts_with("wake ") && l.ends_with("via 192.168.77.255:9"),
        "{l}"
    );
    assert!(rig.app.toasts.items.iter().any(|t| !t.error));
}

/// "Nothing is sent to these hosts" covers the host menu too: a re-probe,
/// Wake-on-LAN (by the host's MAC, whether the list names its MAC or its
/// address) and every launcher are refused with a toast, and a list that
/// does not parse refuses them all.
#[test]
fn excluded_hosts_get_no_reprobe_wake_or_launch() {
    let mut rig = Rig::new(1360.0, 840.0);
    rig.scan();
    let caps = rig.app.menu_caps();
    let broadcast = caps.broadcast.unwrap();
    let r = rig
        .app
        .view
        .rows()
        .iter()
        .find(|r| !r.host.is_self && r.host.mac.is_some_and(|m| m.is_device()))
        .unwrap();
    let (ip, mac) = (r.ip(), r.host.mac.unwrap());
    let refused = |rig: &mut Rig, a: Action| {
        rig.app.last_launch = None;
        rig.app.toasts.items.clear();
        let before = rig.sim.cmd_log().len();
        rig.act(a);
        rig.frames(3);
        assert!(rig.app.job.is_none(), "a job started");
        assert_eq!(rig.app.last_launch, None);
        assert!(rig.app.toasts.items.iter().any(|t| t.error));
        assert_eq!(rig.sim.cmd_log().len(), before, "commands were sent");
    };
    for list in [ip.to_string(), mac.format_with(':')] {
        rig.app.settings.exclude = list;
        refused(&mut rig, Action::Reprobe(ip));
        refused(&mut rig, Action::Launch(Launch::Wake { mac, broadcast }));
        refused(&mut rig, Action::Launch(Launch::Ping(ip)));
        refused(
            &mut rig,
            Action::Launch(Launch::Web {
                ip,
                port: 80,
                tls: false,
            }),
        );
    }
    // A list that does not parse: nothing goes anywhere.
    rig.app.settings.exclude = "not a host".into();
    refused(&mut rig, Action::Launch(Launch::Ping(ip)));
    // Another host is not affected.
    rig.app.settings.exclude = "192.0.2.9".into();
    rig.act(Action::Launch(Launch::Ping(ip)));
    assert!(rig.app.last_launch.is_some());
}

/// A public range asks first, a large one too, refused ranges and a bad
/// exclude list stop with a toast; nothing starts before an answer.
#[test]
fn confirmations_and_refusals() {
    use crate::dialogs::ConfirmKind;
    let mut rig = Rig::new(1360.0, 840.0);
    let try_range = |rig: &mut Rig, r: &str| {
        rig.app.toasts.items.clear();
        rig.app.settings.range = r.into();
        rig.act(Action::Scan);
    };
    try_range(&mut rig, "8.8.8.0/24");
    assert!(matches!(
        rig.app.confirm.as_ref().map(|c| &c.kind),
        Some(ConfirmKind::PublicRange { .. })
    ));
    assert!(rig.app.job.is_none());
    rig.app.confirm = None;
    rig.app.pending_confirmed = super::scans::Confirmed::default();
    try_range(&mut rig, "10.0.0.0/19");
    assert!(matches!(
        rig.app.confirm.as_ref().map(|c| &c.kind),
        Some(ConfirmKind::LargeRange {
            addresses: 8190,
            ..
        })
    ));
    assert!(rig.app.job.is_none());
    rig.app.confirm = None;
    for refused in ["127.0.0.1", "224.0.0.0/24", "not a range"] {
        try_range(&mut rig, refused);
        assert!(
            rig.app.confirm.is_none() && rig.app.job.is_none(),
            "{refused}"
        );
        assert!(rig.app.toasts.items.iter().any(|t| t.error), "{refused}");
    }
    rig.app.settings.range.clear();
    rig.app.settings.exclude = "192.168.77.300".into();
    rig.app.toasts.items.clear();
    rig.act(Action::Scan);
    assert!(rig.app.job.is_none(), "a bad exclude list never scans");
    assert!(rig.app.toasts.items.iter().any(|t| t.error));
}

/// Esc stops a running scan (the partial view stays, marked cancelled);
/// F5 while a scan runs does not start a second one.
#[test]
fn escape_stops_a_running_scan() {
    let mut rig = Rig::new(1360.0, 840.0);
    // A real-time simulator: the scan takes seconds.
    rig.app.backend = Some(Arc::new(SimBackend::demo_realtime(7, false, 1.0)));
    rig.key(Key::F5, Modifiers::NONE);
    assert!(rig.app.job.is_some());
    std::thread::sleep(std::time::Duration::from_millis(300));
    rig.frames(2);
    rig.key(Key::F5, Modifiers::NONE);
    rig.key(Key::Escape, Modifiers::NONE);
    rig.finish_job();
    let f = rig.app.view.finished.expect("finished");
    assert!(f.cancelled);
    assert!(!rig.app.view.running);
}

/// Several adapters: the picker ranks them (gateway-less virtual switches
/// under "Other") and a choice is scanned.
#[test]
fn the_adapter_picker_lists_every_adapter() {
    let mut rig = Rig::new(1360.0, 840.0);
    rig.sim.with_network(|n| {
        let mut wifi = n.adapter.clone();
        wifi.luid = 0x77;
        wifi.if_index = 77;
        wifi.friendly_name = "Wi-Fi".into();
        wifi.medium = lanring_win::adapters::Medium::Wifi;
        wifi.metric = 50;
        wifi.ipv4 = vec![(Ipv4Addr::new(10, 7, 0, 20), 24)];
        wifi.gateways = vec![Ipv4Addr::new(10, 7, 0, 1)];
        let mut vm = n.adapter.clone();
        vm.luid = 0x99;
        vm.if_index = 99;
        vm.friendly_name = "vEthernet (WSL)".into();
        vm.description = "Hyper-V Virtual Ethernet Adapter".into();
        vm.hardware = false;
        vm.connector_present = false;
        vm.ipv4 = vec![(Ipv4Addr::new(172, 20, 0, 1), 20)];
        vm.gateways = Vec::new();
        n.other_adapters = vec![vm, wifi];
    });
    // A new choice queries the adapters again.
    rig.act(Action::PickAdapter(Some(0x77)));
    let started = std::time::Instant::now();
    while rig.app.adapters.len() < 3 && started.elapsed().as_secs() < 10 {
        std::thread::sleep(std::time::Duration::from_millis(5));
        rig.frames(1);
    }
    let names: Vec<(&str, bool)> = rig
        .app
        .adapters
        .iter()
        .map(|a| (a.name.as_str(), a.other))
        .collect();
    assert_eq!(names.len(), 3, "{names:?}");
    assert_eq!(names.last(), Some(&("vEthernet (WSL)", true)));
    assert!(names.iter().filter(|n| !n.1).count() == 2);
    assert_eq!(rig.app.settings.adapter, Some(0x77));
    // The automatic plan follows the choice: the Wi-Fi's /24.
    assert_eq!(
        rig.app
            .auto_plan
            .as_ref()
            .map(|p| p.range.to_string())
            .as_deref(),
        Some("10.7.0.0/24")
    );
    // Back to automatic.
    rig.act(Action::PickAdapter(None));
    assert_eq!(rig.app.settings.adapter, None);
}

/// `--live` gives a script the real backend, but its `scan` is refused
/// until the script set an exclude list (and nothing is sent here).
#[test]
fn a_live_script_needs_an_exclude_list_to_scan() {
    let ctx = Context::default();
    let cc = eframe::CreationContext::_new_kittest(ctx.clone());
    let mut app = App::new(
        &cc,
        Options {
            demo: None,
            script: Some("scan; wait 600".into()),
            keep_state: false,
            live: true,
        },
    );
    assert!(app.may_scan());
    let mut frame = eframe::Frame::_new_kittest();
    for k in 0..4 {
        let mut raw = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1360.0, 840.0))),
            time: Some(f64::from(k) * 0.1),
            ..RawInput::default()
        };
        // What eframe does before each frame: the harness drives it.
        eframe::App::raw_input_hook(&mut app, &ctx, &mut raw);
        let mut out = ctx.run_ui(raw, |ui| eframe::App::ui(&mut app, ui, &mut frame));
        out.textures_delta.clear();
    }
    assert!(app.job.is_none(), "a live script scanned without excludes");
    let errors = app.harness.as_ref().unwrap().errors.clone();
    assert!(
        errors.iter().any(|e| e.contains("set exclude")),
        "{errors:?}"
    );
    // F5 (or the Scan button, or a re-probe) is refused the same way.
    app.actions.push(Action::Scan);
    app.actions
        .push(Action::Reprobe(Ipv4Addr::new(192, 0, 2, 1)));
    let raw = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1360.0, 840.0))),
        time: Some(0.9),
        ..RawInput::default()
    };
    let mut out = ctx.run_ui(raw, |ui| eframe::App::ui(&mut app, ui, &mut frame));
    out.textures_delta.clear();
    assert!(
        app.job.is_none(),
        "F5 in a live script scanned without excludes"
    );
    let n = app.harness.as_ref().unwrap().errors.len();
    assert!(
        n >= errors.len() + 2,
        "{:?}",
        app.harness.as_ref().unwrap().errors
    );
    // Launchers stay recorded only, as in every script.
    app.actions
        .push(Action::Launch(Launch::Ping(Ipv4Addr::new(192, 0, 2, 1))));
    let raw = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1360.0, 840.0))),
        time: Some(1.0),
        ..RawInput::default()
    };
    let mut out = ctx.run_ui(raw, |ui| eframe::App::ui(&mut app, ui, &mut frame));
    out.textures_delta.clear();
    assert!(
        app.last_launch
            .as_deref()
            .is_some_and(|l| l.contains("PING")),
        "{:?}",
        app.last_launch
    );
}
