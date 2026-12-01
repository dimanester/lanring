//! Executing [`Action`]s: scans, launches, copies, known-store edits,
//! exports and dialogs.
//!
//! Launchers never run in scripted or demo runs: the app records what
//! would have run (`last_launch` in the harness log) and says so in a
//! toast. Copies in scripted runs go to the log instead of the clipboard.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use eframe::egui::Context;
use lanring_core::export::{self, ExportHost, HostMeta, NetworkMeta, ScanMeta};
use lanring_core::host::HostState;

use super::App;
use super::scans::Confirmed;
use crate::actions::{Action, CopyWhat, ExportFormat};
use crate::dialogs::{Confirm, ConfirmKind};
use crate::platform::{self, Launch, ShellCall};

impl App {
    pub(super) fn apply(&mut self, ctx: &Context, action: Action) {
        let tr = self.tr();
        let now = self.now();
        match action {
            Action::Select(ip) => {
                self.selected = ip;
                self.table.scroll_to = ip;
            }
            Action::Default(ip) => {
                self.selected = Some(ip);
                let web = self
                    .view
                    .row(ip)
                    .and_then(|r| r.web_ports().first().copied());
                if let Some((port, tls)) = web {
                    self.launch(ctx, Launch::Web { ip, port, tls });
                }
            }
            Action::Scan => self.start_scan(ctx, Confirmed::default()),
            Action::Stop => self.stop_scan(),
            Action::Launch(l) => self.launch(ctx, l),
            Action::StartRename(ip) => {
                if self.view.row(ip).is_some_and(|r| r.key.is_some()) {
                    let current = self
                        .view
                        .row(ip)
                        .and_then(|r| r.custom.clone())
                        .unwrap_or_default();
                    self.settings.right_panel = true;
                    self.selected = Some(ip);
                    self.table.scroll_to = Some(ip);
                    self.table.editing = Some((ip, current, false));
                } else {
                    self.toasts.info(tr.s.toast_not_known_yet, now);
                }
            }
            Action::Rename(ip, name) => {
                self.edit_known(ip, |store, net, key| {
                    store.rename(net, key, name.as_deref())
                });
            }
            Action::Copy(what, ip) => {
                let Some(r) = self.view.row(ip) else { return };
                let text = match what {
                    CopyWhat::Ip => Some(ip.to_string()),
                    CopyWhat::Mac => r.host.mac.map(|m| m.format_with(':')),
                    CopyWhat::Name => r.name.clone(),
                    CopyWhat::Row => Some(self.row_text(ip)),
                };
                if let Some(t) = text {
                    self.copy(ctx, t);
                }
            }
            Action::Reprobe(ip) => self.start_reprobe(ctx, ip),
            Action::SetNoProbe(ip, on) => {
                self.edit_known(ip, |store, net, key| store.set_no_probe(net, key, on));
            }
            Action::MarkKnown(ip) => {
                self.edit_known(ip, |store, net, key| store.mark_known(net, key));
            }
            Action::MarkAllKnown => {
                if let Some(id) =
                    super::scans::known_network(&self.known, &self.view).map(|n| n.id.clone())
                {
                    self.known.mark_all_known(&id);
                    self.save_known();
                    self.reattach_known();
                }
            }
            Action::AskForget(ip) => {
                let name = self
                    .view
                    .row(ip)
                    .and_then(|r| r.name.clone())
                    .unwrap_or_else(|| ip.to_string());
                self.confirm = Some(Confirm::new(ConfirmKind::Forget { ip, name }));
            }
            Action::Export(format) => self.export(format),
            Action::Zoom(b) => {
                self.ring.set_zoom(b);
                // The table follows: the block's first row moves to the
                // top (unless the selection is in the block already).
                if let Some((s, e)) = b.and_then(|b| crate::ring::block_bounds(&self.view, b)) {
                    let inside = |ip: Ipv4Addr| (s..=e).contains(&ip);
                    if !self.selected.is_some_and(inside) {
                        let order = self.order();
                        let rows = self.view.rows();
                        if let Some(&i) = order.iter().find(|&&i| inside(rows[i].ip())) {
                            self.table.scroll_to = Some(rows[i].ip());
                            self.table.scroll_to_top = true;
                        }
                    }
                }
            }
            Action::SetRange(r) => self.settings.range = r,
            Action::PickAdapter(l) => self.settings.adapter = l,
            Action::ShowSupport => self.support.open = true,
            Action::ShowAbout => self.about_open = true,
            Action::OpenUrl(url) => {
                if self.script_mode {
                    // Scripted runs never start the browser.
                    self.opened_url = Some(url);
                    self.toasts.info(tr.s.toast_script_skipped, now);
                } else {
                    self.shell_call(ctx, ShellCall::OpenLink, move || platform::open_url(url));
                }
            }
            Action::CopyText(text) => {
                self.copy(ctx, text.to_string());
            }
        }
    }

    /// Copies text (to the harness log in scripted runs).
    fn copy(&mut self, ctx: &Context, text: String) {
        let now = self.now();
        let msg = self.tr().s.toast_copied;
        if self.script_mode {
            self.last_copied = Some(text);
        } else {
            ctx.copy_text(text);
        }
        self.toasts.info(msg, now);
    }

    /// A launcher: on the shell thread, or only recorded in scripted and
    /// demo runs.
    fn launch(&mut self, ctx: &Context, l: Launch) {
        let now = self.now();
        let tr = self.tr();
        // "Nothing is sent to these hosts" covers what the user starts
        // from the menu too (SPEC.md §4.5), in every mode.
        let (ip, mac) = match &l {
            Launch::Web { ip, .. }
            | Launch::Rdp(ip)
            | Launch::Ssh(ip)
            | Launch::Ping(ip)
            | Launch::Shares(ip) => (Some(*ip), None),
            Launch::Wake { mac, .. } => (None, Some(*mac)),
        };
        if self.refuse_excluded(ip, mac) {
            return;
        }
        if self.script_mode || self.demo() {
            let what = l.describe();
            self.toasts.info(tr.would_run(&what, self.demo()), now);
            self.last_launch = Some(what);
            return;
        }
        self.last_launch = Some(l.describe());
        self.shell_call(ctx, ShellCall::Launch, move || l.run());
    }

    /// Runs a call on the shell thread; its result comes back through
    /// `poll_background`.
    pub(super) fn shell_call(
        &mut self,
        ctx: &Context,
        kind: ShellCall,
        f: impl FnOnce() -> std::io::Result<()> + Send + 'static,
    ) {
        let tx = self.shell_tx.clone();
        let ctx2 = ctx.clone();
        let queued = platform::on_shell_thread(move || {
            let _ = tx.send((kind, f()));
            ctx2.request_repaint();
        });
        if !queued {
            let now = self.now();
            let msg = format!(
                "{}: shell thread unavailable",
                self.tr().s.toast_launch_failed
            );
            self.toasts.error(msg, now);
        }
    }

    /// Applies a known-store edit to a host's device and saves.
    fn edit_known(
        &mut self,
        ip: Ipv4Addr,
        f: impl FnOnce(
            &mut lanring_core::known::KnownStore,
            &str,
            &lanring_core::known::DeviceKey,
        ) -> bool,
    ) {
        let key = self.view.row(ip).and_then(|r| r.key);
        let net = super::scans::known_network(&self.known, &self.view).map(|n| n.id.clone());
        let done = match (key, net) {
            (Some(k), Some(n)) => f(&mut self.known, &n, &k),
            _ => false,
        };
        if done {
            self.save_known();
            self.reattach_known();
        } else {
            let now = self.now();
            self.toasts.info(self.tr().s.toast_not_known_yet, now);
        }
    }

    /// "Forget": removes the device; an offline row leaves the view.
    pub(super) fn forget(&mut self, ip: Ipv4Addr) {
        self.edit_known(ip, |store, net, key| store.forget(net, key));
        if self
            .view
            .row(ip)
            .is_some_and(|r| r.key.is_none() && r.host.state == HostState::OfflineKnown)
        {
            self.view.drop_row(ip);
            if self.selected == Some(ip) {
                self.selected = None;
            }
        }
    }

    /// A row as tab-separated text (IP, name, MAC, vendor, services).
    fn row_text(&self, ip: Ipv4Addr) -> String {
        let Some(r) = self.view.row(ip) else {
            return String::new();
        };
        let services: Vec<String> = r
            .services()
            .iter()
            .map(|(p, s)| format!("{s}:{p}"))
            .collect();
        [
            ip.to_string(),
            r.name.clone().unwrap_or_default(),
            r.host.mac.map(|m| m.format_with(':')).unwrap_or_default(),
            r.vendor.unwrap_or_default().to_string(),
            services.join(" "),
        ]
        .join("\t")
    }

    /// The export text of the table's rows (in the table's order).
    pub(super) fn export_text(&mut self, format: ExportFormat) -> String {
        let order = self.order();
        let rows: Vec<&crate::model::Row> = order.iter().map(|&i| &self.view.rows()[i]).collect();
        let hosts: Vec<ExportHost<'_>> = rows
            .iter()
            .map(|r| ExportHost {
                host: &r.host,
                meta: HostMeta {
                    vendor: r.vendor,
                    custom_name: r.custom.as_deref(),
                    first_seen: r.first_seen,
                    last_seen: r.last_seen,
                    new: r.new,
                },
            })
            .collect();
        let suffix = self
            .view
            .network
            .as_ref()
            .map(|n| n.dns_suffix.clone())
            .filter(|s| !s.is_empty());
        match format {
            ExportFormat::Csv => export::to_csv(&hosts, suffix.as_deref()),
            ExportFormat::Json => {
                let started = self
                    .job
                    .as_ref()
                    .map_or(self.now_unix(), |j| j.started_unix);
                let meta = ScanMeta {
                    tool: format!("lanring {}", env!("CARGO_PKG_VERSION")),
                    started,
                    elapsed_ms: self.view.finished.map_or(0, |f| f.elapsed_ms),
                    cancelled: self.view.finished.is_some_and(|f| f.cancelled),
                    network: self
                        .view
                        .network
                        .as_ref()
                        .map(|n| NetworkMeta {
                            adapter: n.adapter.clone(),
                            ip: Some(n.ip),
                            prefix: Some(n.net.prefix()),
                            gateway: n.gateway,
                            dns: n.dns.clone(),
                        })
                        .unwrap_or_default(),
                    range: self.view.range.map(|r| r.to_string()).unwrap_or_default(),
                    link: self
                        .view
                        .link
                        .map(|l| l.as_str().to_string())
                        .unwrap_or_default(),
                    notes: self
                        .view
                        .notes
                        .iter()
                        .map(|n| n.name().to_string())
                        .collect(),
                    dns_suffix: suffix,
                };
                let mut t = export::to_json(&meta, &hosts);
                t.push('\n');
                t
            }
        }
    }

    /// The default export file name (`lanring-192.168.77.0-24-2026-11-28.csv`).
    fn export_name(&self, format: ExportFormat) -> String {
        let range = self.view.range.map(|r| r.to_string()).unwrap_or_default();
        let local = (self.local_time_fn())(self.now_unix());
        let (y, m, d) = crate::i18n::civil_from_days(local.div_euclid(86_400));
        export::file_name(&range, &format!("{y:04}-{m:02}-{d:02}"), format.ext())
    }

    /// Export: the save dialog on a thread (scripted runs use
    /// [`App::export_to`]).
    fn export(&mut self, format: ExportFormat) {
        if self.view.rows().is_empty() || self.export_rx.is_some() {
            return;
        }
        let text = self.export_text(format);
        if self.script_mode {
            let path = std::env::temp_dir()
                .join("lanring-dev")
                .join(self.export_name(format));
            self.write_export(&path, &text);
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let tr = self.tr();
        let name = self.export_name(format);
        let title = tr.s.export.to_string();
        let filter = match format {
            ExportFormat::Csv => tr.s.export_csv,
            ExportFormat::Json => tr.s.export_json,
        }
        .to_string();
        let spawned = std::thread::Builder::new()
            .name("lanring-save".into())
            .spawn(move || {
                let path = platform::save_file_dialog(&title, &name, format.ext(), &filter);
                let _ = tx.send((path, text));
            });
        if spawned.is_ok() {
            self.export_rx = Some(rx);
        }
    }

    /// The harness `export <file>`: a bare name goes to
    /// `%TEMP%\lanring-dev`.
    pub(super) fn export_to(&mut self, file: &Path) {
        let format = match file.extension().and_then(|e| e.to_str()) {
            Some(e) if e.eq_ignore_ascii_case("json") => ExportFormat::Json,
            _ => ExportFormat::Csv,
        };
        let path: PathBuf = if file.is_absolute() {
            file.to_path_buf()
        } else {
            std::env::temp_dir().join("lanring-dev").join(file)
        };
        let text = self.export_text(format);
        self.write_export(&path, &text);
    }

    /// Writes an export and says where it went.
    pub(super) fn write_export(&mut self, path: &Path, text: &str) {
        let now = self.now();
        let tr = self.tr();
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        match std::fs::write(path, text) {
            Ok(()) => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                self.toasts.info(tr.exported(&name), now);
                self.last_export = Some(path.to_path_buf());
            }
            Err(e) => {
                self.toasts
                    .error(format!("{}: {e}", tr.s.toast_export_failed), now);
            }
        }
    }
}
