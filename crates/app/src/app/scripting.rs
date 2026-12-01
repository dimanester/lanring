//! Test-harness glue: applying [`AppCmd`]s, the probe points scripts aim
//! at, and the JSON state dump (`log <file>`).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use eframe::egui::{Context, Pos2, ViewportCommand};
use lanring_core::ports::parse_port_list;

use super::App;
use crate::actions::Action;
use crate::harness::{self, AppCmd};
use crate::model::StateFilter;
use crate::settings::{ColorMode, Column, LangPref, ThemePref};
use crate::theme;

impl App {
    pub(super) fn run_harness_cmds(&mut self, ctx: &Context) {
        let Some(h) = &mut self.harness else { return };
        let cmds = h.take_app_cmds();
        let pending = Arc::clone(&h.shots_pending);
        for cmd in cmds {
            match cmd {
                AppCmd::Resize(v) => ctx.send_viewport_cmd(ViewportCommand::InnerSize(v)),
                AppCmd::Shot(path) => {
                    let pending = Arc::clone(&pending);
                    let ctx2 = ctx.clone();
                    ctx.request_screenshot(move |img| {
                        if let Err(e) = harness::save_png(&path, &img) {
                            eprintln!("[lanring] screenshot {} failed: {e}", path.display());
                        }
                        pending.fetch_sub(1, Ordering::AcqRel);
                        ctx2.request_repaint();
                    });
                }
                AppCmd::Lang(l) => {
                    self.settings.language = match l.as_str() {
                        "uk" => LangPref::Uk,
                        "en" => LangPref::En,
                        _ => LangPref::Auto,
                    }
                }
                AppCmd::Theme(t) => {
                    self.settings.theme = match t.as_str() {
                        "light" => ThemePref::Light,
                        "dark" => ThemePref::Dark,
                        _ => ThemePref::System,
                    };
                    theme::apply_theme_pref(ctx, self.settings.theme);
                }
                AppCmd::Colors(c) => {
                    self.settings.color_mode = if c == "state" {
                        ColorMode::State
                    } else {
                        ColorMode::Type
                    }
                }
                AppCmd::Scan(range) => {
                    if !self.demo() && !self.live {
                        // Scripts never start a real scan.
                        self.harness_error("scan: only with --demo or --live".into());
                        continue;
                    }
                    if self.live && self.settings.exclude_list().map_or(true, |l| l.is_empty()) {
                        // A live script names the hosts that must get
                        // nothing (`set exclude …`) before it may scan.
                        self.harness_error("scan: --live needs `set exclude <list>` first".into());
                        continue;
                    }
                    if let Some(r) = range {
                        self.settings.range = r;
                    }
                    self.actions.push(Action::Scan);
                }
                AppCmd::Stop => self.actions.push(Action::Stop),
                AppCmd::Select(ip) => match ip.map(|s| s.parse()) {
                    None => self.actions.push(Action::Select(None)),
                    Some(Ok(ip)) => self.actions.push(Action::Select(Some(ip))),
                    Some(Err(_)) => self.harness_error("select: not an IPv4 address".into()),
                },
                AppCmd::Filter(t) => self.search_text = t,
                AppCmd::Chip(c) => {
                    if let Some(f) = StateFilter::from_key(&c) {
                        self.chip = f;
                    }
                }
                AppCmd::Zoom(b) => self.actions.push(Action::Zoom(b)),
                AppCmd::Export(p) => self.export_to(&p),
                AppCmd::Panel(p, on) => match p.as_str() {
                    "left" => self.settings.left_panel = on,
                    _ => self.settings.right_panel = on,
                },
                AppCmd::Set(k, v) => self.harness_set(&k, &v),
                AppCmd::Log(path) => {
                    let v = self.state_json(ctx);
                    let text = serde_json::to_string_pretty(&v).unwrap_or_default();
                    if let Some(dir) = path.parent() {
                        let _ = std::fs::create_dir_all(dir);
                    }
                    if let Err(e) = std::fs::write(&path, text) {
                        eprintln!("[lanring] log {} failed: {e}", path.display());
                    }
                }
                AppCmd::Synth(range, n) => {
                    if !self.demo() {
                        self.harness_error("synth: only with --demo".into());
                        continue;
                    }
                    match crate::model::NetView::synthetic(&range, n) {
                        Ok(v) => {
                            self.view = v;
                            self.ring.reset();
                            self.selected = None;
                        }
                        Err(e) => self.harness_error(format!("synth: {e}")),
                    }
                }
                AppCmd::IdleStart => {
                    self.idle = Some(super::IdleWindow {
                        start_frame: self.frames.count,
                        start_cpu: lanring_win::process::cpu_time(),
                        frames: None,
                        cpu_ms: None,
                        seconds: 0.0,
                        causes: Vec::new(),
                    });
                }
                AppCmd::IdleEnd(secs) => {
                    if let Some(w) = &mut self.idle {
                        // The wake-up frame that ends the window is not
                        // counted (this command runs in it).
                        w.frames = Some(self.frames.count.saturating_sub(w.start_frame + 1));
                        w.cpu_ms = w
                            .start_cpu
                            .zip(lanring_win::process::cpu_time())
                            .map(|(a, b)| b.saturating_sub(a).as_secs_f64() * 1000.0);
                        w.seconds = secs;
                    }
                }
                AppCmd::Quit => ctx.send_viewport_cmd(ViewportCommand::Close),
            }
        }
    }

    fn harness_error(&mut self, e: String) {
        eprintln!("[lanring] {e}");
        if let Some(h) = &mut self.harness {
            h.errors.push(e);
        }
    }

    /// `set <key> <value>` (see `harness.rs`).
    fn harness_set(&mut self, k: &str, v: &str) {
        let on = matches!(v, "on" | "true" | "1" | "yes");
        let ms = || v.parse::<u32>().ok();
        let s = &mut self.settings;
        match k {
            "ports" if v == "default" => s.ports = lanring_core::ports::DEFAULT_PORTS.to_vec(),
            "ports" => match parse_port_list(v) {
                Ok(p) => s.ports = p,
                Err(e) => return self.harness_error(format!("set ports: {e}")),
            },
            "icmp" => s.icmp_timeout_ms = ms().unwrap_or(s.icmp_timeout_ms),
            "tcp" => s.tcp_timeout_ms = ms(),
            "sweep" => s.sweep_ms = ms().unwrap_or(s.sweep_ms),
            "offline" => s.show_offline = on,
            "new" => {
                s.flag_new = on;
                self.reattach_known();
            }
            "names" => s.names = on,
            "gentle" => s.gentle = on,
            "probe-ports" => s.probe_ports = on,
            "layout" => {
                s.ring_layout = match v {
                    "compact" => crate::settings::RingLayout::Compact,
                    "uniform" => crate::settings::RingLayout::Uniform,
                    _ => return self.harness_error(format!("set layout: {v}?")),
                }
            }
            "exclude" => s.exclude = v.to_string(),
            "column" => {
                let (name, state) = v.split_once(' ').unwrap_or((v, "on"));
                match Column::from_key(name) {
                    Some(c) => s.set_column(c, matches!(state.trim(), "on" | "true" | "1")),
                    None => return self.harness_error(format!("set column: {name}?")),
                }
            }
            "sort" => {
                let (name, dir) = v.split_once(' ').unwrap_or((v, "asc"));
                match Column::from_key(name) {
                    Some(c) => {
                        s.sort = c;
                        s.sort_ascending = dir.trim() != "desc";
                    }
                    None => return self.harness_error(format!("set sort: {name}?")),
                }
            }
            _ => return self.harness_error(format!("set: {k}?")),
        }
        self.settings.sanitize();
    }

    /// Named probe points: buttons (`btn:<name>`), the confirmation's
    /// `btn:ok` / `btn:cancel`, the Support dialog's buttons, the About
    /// dialog's `btn:about-close`, the table rows (`row:<ip>`) and what
    /// menus and popups recorded through `harness::probe`. The
    /// ring's (`host:`, `slot:`, `block:`, `center`) are resolved from
    /// its geometry (see `ring_view.rs`).
    pub(super) fn probe_points(&self) -> Vec<(String, Pos2)> {
        let mut out: Vec<(String, Pos2)> = self
            .probes
            .iter()
            .map(|(k, r)| (format!("btn:{k}"), r.center()))
            .collect();
        if let Some(c) = &self.confirm {
            if let Some(r) = c.ok_rect {
                out.push(("btn:ok".into(), r.center()));
            }
            if let Some(r) = c.cancel_rect {
                out.push(("btn:cancel".into(), r.center()));
            }
        }
        for &(k, r) in &self.support.probes {
            out.push((format!("btn:{k}"), r.center()));
        }
        if let Some(r) = self.about_close {
            out.push(("btn:about-close".into(), r.center()));
        }
        for (ip, r) in &self.table.row_rects {
            out.push((format!("row:{ip}"), r.center()));
        }
        for (k, r) in &self.ui_probes {
            out.push((format!("btn:{k}"), r.center()));
        }
        out
    }

    /// Hands the probe points to the harness (once per frame).
    pub(super) fn publish_probes(&mut self) {
        if self.harness.is_none() {
            return;
        }
        let probes = self.probe_points().into_iter().collect();
        if let Some(h) = &mut self.harness {
            h.probes = probes;
        }
    }

    pub(super) fn state_json(&self, ctx: &Context) -> serde_json::Value {
        let v = &self.view;
        let c = v.counts();
        let row_json = |ip: std::net::Ipv4Addr| -> serde_json::Value {
            match v.row(ip) {
                Some(r) => serde_json::json!({
                    "ip": ip.to_string(), "name": r.name, "custom": r.custom,
                    "kind": r.host.kind.as_str(), "state": r.host.state.as_str(), "new": r.new,
                    "mac": r.host.mac.map(|m| m.to_string()), "vendor": r.vendor,
                    "no_probe": r.no_probe, "known": r.key.is_some(),
                }),
                None => serde_json::json!({ "ip": ip.to_string() }),
            }
        };
        let visible = self
            .visible_cache
            .as_ref()
            .map_or(v.rows().len(), |(_, vis)| {
                vis.iter().filter(|&&b| b).count()
            });
        let order: Vec<String> = self
            .order_cache
            .as_ref()
            .map(|(_, o)| o.iter().map(|&i| v.rows()[i].ip().to_string()).collect())
            .unwrap_or_default();
        let screen = ctx.content_rect();
        let probes: serde_json::Map<String, serde_json::Value> = self
            .probe_points()
            .into_iter()
            .filter(|(k, _)| !k.starts_with("row:"))
            .map(|(k, p)| (k, serde_json::json!([p.x.round(), p.y.round()])))
            .collect();
        let job = self.job.as_ref().map(|j| match j.kind {
            super::scans::JobKind::Full => "scan".to_string(),
            super::scans::JobKind::Reprobe(ip) => format!("reprobe {ip}"),
        });
        let st = &self.settings;
        serde_json::json!({
            "demo": self.demo, "script": self.script_mode, "live": self.live,
            "scan": {
                "job": job,
                "running": v.running,
                "range": v.range.map(|r| r.to_string()),
                "link": v.link.map(|l| l.as_str()),
                "addresses": v.addresses,
                "phase": v.progress.map(|p| p.phase.as_str()),
                "progress": v.progress.map(|p| [p.done, p.total]),
                "finished": v.finished.map(|f| serde_json::json!({
                    "cancelled": f.cancelled, "elapsed_ms": f.elapsed_ms })),
                "notes": v.notes.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
                "serial": v.serial(),
                "known_network": v.known_id,
            },
            "network": self.net_card().map(|n| serde_json::json!({
                "adapter": n.adapter, "ip": n.ip.to_string(), "prefix": n.prefix,
                "gateway": n.gateway.map(|g| g.to_string()), "gateway_vendor": n.gateway_vendor,
                "dns": n.dns.iter().map(|d| d.to_string()).collect::<Vec<_>>() })),
            "auto_range": self.auto_plan.as_ref().map(|p| p.range.to_string()),
            "adapters": self.adapters.iter().map(|a| a.name.clone()).collect::<Vec<_>>(),
            "counts": { "rows": v.rows().len(), "visible": visible, "online": c.online,
                        "new": c.new, "unconfirmed": c.unconfirmed, "offline": c.offline,
                        "no_response": c.no_response },
            "order": order,
            "selected": self.selected.map(row_json),
            "hovered": self.ring_hover.or(self.table.hovered).map(row_json),
            "filter": { "text": self.search_text, "chip": self.chip.key() },
            "zoom": self.ring.zoom(),
            "editing": self.table.editing.as_ref().map(|e| e.0.to_string()),
            "known": {
                "networks": self.known.networks.len(),
                "file": self.known_file.is_some(),
                // The view's stored network: devices, new (unacknowledged)
                // ones, renamed ones, completed scans.
                "current": super::scans::known_network(&self.known, v).map(|n| serde_json::json!({
                    "devices": n.devices.len(), "new": n.new_count(),
                    "renamed": n.devices.iter().filter(|d| d.custom_name.is_some()).count(),
                    "no_probe": n.devices.iter().filter(|d| d.no_probe).count(),
                    "scans": n.scans })),
            },
            "settings": {
                "lang": format!("{:?}", self.tr().lang), "theme": super::theme_name(ctx),
                "color_mode": format!("{:?}", st.color_mode),
                "ring_layout": format!("{:?}", st.ring_layout),
                "ports": lanring_core::ports::format_port_list(&st.ports),
                "probe_ports": st.probe_ports, "names": st.names,
                "allow_public_dns": st.allow_public_dns, "icmp_timeout_ms": st.icmp_timeout_ms,
                "tcp_timeout_ms": st.tcp_timeout_ms, "sweep_ms": st.sweep_ms, "gentle": st.gentle,
                "show_offline": st.show_offline, "flag_new": st.flag_new,
                "scan_on_start": st.scan_on_start, "exclude": st.exclude,
                "left_panel": st.left_panel, "right_panel": st.right_panel,
                "left_width": st.left_width, "table_width": st.table_width,
                "hidden_columns": st.hidden_columns.iter().map(|c| c.key()).collect::<Vec<_>>(),
                "sort": st.sort.key(), "sort_ascending": st.sort_ascending,
                "range": st.range,
            },
            "probes": probes,
            "idle": self.idle.as_ref().map(|w| serde_json::json!({
                "frames": w.frames, "cpu_ms": w.cpu_ms, "seconds": w.seconds,
                "causes": w.causes })),
            "frames": { "count": self.frames.count,
                        "cpu_ms": super::FrameStats::summary(&self.frames.cpu_ms),
                        "interval_ms": super::FrameStats::summary(&self.frames.interval_ms) },
            "window": { "width": screen.width(), "height": screen.height(), "ppp": ctx.pixels_per_point() },
            "ring": self.ring.stats(),
            "ring_rect": [self.ring_rect.min.x, self.ring_rect.min.y, self.ring_rect.max.x, self.ring_rect.max.y],
            "font": self.ui_font,
            "toasts": self.toasts.items.iter().map(|t| t.text.clone()).collect::<Vec<_>>(),
            "clipboard": self.last_copied,
            "last_launch": self.last_launch,
            "last_export": self.last_export.as_ref().map(|p| p.display().to_string()),
            "support": { "open": self.support.open, "opened_url": self.opened_url },
            "about": self.about_open,
            "settings_open": self.settings_edit.open,
            "title": self.title,
            "confirm": self.confirm.as_ref().map(|c| format!("{:?}", c.kind)),
            "errors": self.harness.as_ref().map(|h| h.errors.clone()).unwrap_or_default(),
        })
    }
}
