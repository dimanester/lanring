//! User intents, and the host context menu that produces most of them.
//!
//! Widgets never mutate the app directly: they return [`Action`]s, which
//! `App::apply` executes after the frame's UI code ran (RingScan's
//! pattern). The ring, the table, the keyboard and the menu share one
//! code path that way. [`host_menu`] is the one context menu of a host,
//! used by both the table and the ring.

use std::net::Ipv4Addr;

use eframe::egui::{self, Button, RichText, Ui};
use lanring_core::Mac;
use lanring_core::host::HostState;

use crate::i18n::Tr;
use crate::model::Row;
use crate::platform::Launch;
use crate::theme::{self, icon};

/// What "Copy" copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyWhat {
    Ip,
    Mac,
    Name,
    /// The row as tab-separated text.
    Row,
}

/// Export file formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Csv,
    Json,
}

impl ExportFormat {
    pub fn ext(self) -> &'static str {
        match self {
            ExportFormat::Csv => "csv",
            ExportFormat::Json => "json",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    /// Select a host (or clear the selection); the table scrolls to it.
    Select(Option<Ipv4Addr>),
    /// Double click / Enter: the host's default action (its web page when
    /// it has one).
    Default(Ipv4Addr),
    /// Scan the range in the toolbar (or the adapter's network).
    Scan,
    /// Stop the running scan.
    Stop,
    /// Leave the app: browser, Remote Desktop, SSH, ping, shares, WoL.
    Launch(Launch),
    /// Start the inline edit of the custom name in the table.
    StartRename(Ipv4Addr),
    /// Set (`Some`) or clear the custom name.
    Rename(Ipv4Addr, Option<String>),
    Copy(CopyWhat, Ipv4Addr),
    /// Probe one host again (ports, names, titles).
    Reprobe(Ipv4Addr),
    /// Set the known store's "Don't probe" flag.
    SetNoProbe(Ipv4Addr, bool),
    /// Acknowledge one new device.
    MarkKnown(Ipv4Addr),
    /// Acknowledge every new device of the network.
    MarkAllKnown,
    /// Ask, then forget a remembered device.
    AskForget(Ipv4Addr),
    /// Export the visible table.
    Export(ExportFormat),
    /// Zoom the ring into a /24 block of a larger range (`None` = out).
    Zoom(Option<u32>),
    /// Put a range into the toolbar's field (a known network).
    SetRange(String),
    /// Choose the adapter (`None` = automatic).
    PickAdapter(Option<u64>),
    /// Open the "Support LanRing" dialog.
    ShowSupport,
    /// Open the About dialog.
    ShowAbout,
    /// Open a fixed `https://` link in the default browser.
    OpenUrl(&'static str),
    /// Copy a fixed text (a donation address) to the clipboard.
    CopyText(&'static str),
}

/// What the host menu needs to know about its target.
#[derive(Clone, Debug, PartialEq)]
pub struct MenuTarget {
    pub ip: Ipv4Addr,
    pub mac: Option<Mac>,
    pub is_self: bool,
    /// Open web ports and whether each is TLS.
    pub web: Vec<(u16, bool)>,
    pub rdp: bool,
    pub ssh: bool,
    pub shares: bool,
    pub has_name: bool,
    /// The known store has the device (rename, don't probe, forget).
    pub known: bool,
    pub no_probe: bool,
    pub new: bool,
    pub offline: bool,
}

impl MenuTarget {
    pub fn of(r: &Row) -> MenuTarget {
        let h = &r.host;
        MenuTarget {
            ip: h.ip,
            mac: h.mac,
            is_self: h.is_self,
            web: r.web_ports(),
            rdp: h.has_open(3389),
            ssh: h.has_open(22),
            shares: h.has_open(445) || h.has_open(139),
            has_name: r.name.is_some(),
            known: r.key.is_some(),
            no_probe: r.no_probe,
            new: r.new,
            offline: h.state == HostState::OfflineKnown,
        }
    }
}

/// What the menu may offer.
#[derive(Clone, Copy, Debug)]
pub struct MenuCaps {
    /// A re-probe can start (no scan runs).
    pub can_reprobe: bool,
    /// The directed broadcast of the host's network, for Wake-on-LAN.
    pub broadcast: Option<Ipv4Addr>,
}

/// A menu entry with an icon and an optional shortcut (RingScan's
/// `item()`), published to the harness as `@btn:menu-<probe>`; true when
/// clicked.
pub fn item(
    ui: &mut Ui,
    probe: &str,
    glyph: &str,
    text: &str,
    enabled: bool,
    shortcut: Option<&str>,
) -> bool {
    let pal = theme::current(ui.ctx());
    let icon = RichText::new(glyph)
        .font(theme::icon_font(14.0))
        .color(if enabled {
            pal.text_dim
        } else {
            pal.text_faint
        });
    let mut b = Button::new((icon, text)).frame_when_inactive(false);
    if let Some(s) = shortcut {
        b = b.shortcut_text(RichText::new(s).color(pal.text_faint).size(12.0));
    }
    let r = ui.add_enabled(enabled, b);
    crate::harness::probe(ui.ctx(), &format!("menu-{probe}"), r.rect);
    r.clicked()
}

/// A submenu entry with an icon (`@btn:menu-<probe>`).
fn submenu(ui: &mut Ui, probe: &str, glyph: &str, text: &str, add: impl FnOnce(&mut Ui)) {
    let pal = theme::current(ui.ctx());
    let icon = RichText::new(glyph)
        .font(theme::icon_font(14.0))
        .color(pal.text_dim);
    let r = ui.menu_button((icon, text), add);
    crate::harness::probe(ui.ctx(), &format!("menu-{probe}"), r.response.rect);
}

/// Fills the context menu of a host; returns the chosen action.
pub fn host_menu(ui: &mut Ui, tr: Tr, t: &MenuTarget, caps: MenuCaps) -> Option<Action> {
    let s = tr.s;
    ui.set_min_width(260.0);
    let ip = t.ip;
    let mut out = None;
    match t.web.as_slice() {
        [] => {
            item(
                ui,
                "web",
                icon::GLOBE,
                s.menu_open_web,
                false,
                Some("Enter"),
            );
        }
        ports => submenu(ui, "web", icon::GLOBE, s.menu_open_web, |ui| {
            for &(port, tls) in ports {
                let label = tr.web_port_label(port, tls);
                if item(ui, &format!("web-{port}"), icon::OPEN, &label, true, None) {
                    out = Some(Action::Launch(Launch::Web { ip, port, tls }));
                }
            }
        }),
    }
    if item(ui, "rdp", icon::REMOTE, s.menu_rdp, t.rdp, None) {
        out = Some(Action::Launch(Launch::Rdp(ip)));
    }
    if item(ui, "ssh", icon::TERMINAL, s.menu_ssh, t.ssh, None) {
        out = Some(Action::Launch(Launch::Ssh(ip)));
    }
    if item(ui, "shares", icon::FOLDER, s.menu_shares, t.shares, None) {
        out = Some(Action::Launch(Launch::Shares(ip)));
    }
    if item(ui, "ping", icon::PING, s.menu_ping, true, None) {
        out = Some(Action::Launch(Launch::Ping(ip)));
    }
    let wake = match (t.mac, caps.broadcast) {
        (Some(mac), Some(broadcast)) if !t.is_self && mac.is_device() => {
            Some(Launch::Wake { mac, broadcast })
        }
        _ => None,
    };
    if item(ui, "wake", icon::POWER, s.menu_wake, wake.is_some(), None)
        && let Some(w) = wake
    {
        out = Some(Action::Launch(w));
    }
    ui.separator();
    if item(
        ui,
        "rename",
        icon::RENAME,
        s.menu_rename,
        t.known,
        Some("F2"),
    ) {
        out = Some(Action::StartRename(ip));
    }
    submenu(ui, "copy", icon::COPY, s.menu_copy, |ui| {
        if item(
            ui,
            "copy-ip",
            icon::COPY,
            s.menu_copy_ip,
            true,
            Some("Ctrl+C"),
        ) {
            out = Some(Action::Copy(CopyWhat::Ip, ip));
        }
        if item(
            ui,
            "copy-mac",
            icon::COPY,
            s.menu_copy_mac,
            t.mac.is_some(),
            None,
        ) {
            out = Some(Action::Copy(CopyWhat::Mac, ip));
        }
        if item(
            ui,
            "copy-name",
            icon::COPY,
            s.menu_copy_name,
            t.has_name,
            None,
        ) {
            out = Some(Action::Copy(CopyWhat::Name, ip));
        }
        if item(ui, "copy-row", icon::COPY, s.menu_copy_row, true, None) {
            out = Some(Action::Copy(CopyWhat::Row, ip));
        }
    });
    ui.separator();
    if item(
        ui,
        "reprobe",
        icon::REFRESH,
        s.menu_reprobe,
        caps.can_reprobe,
        None,
    ) {
        out = Some(Action::Reprobe(ip));
    }
    {
        // A toggle: its own glyph, and a check mark where a shortcut goes
        // while it is on (a bare checkbox read as a missing icon).
        let pal = theme::current(ui.ctx());
        let enabled = t.known && !t.is_self;
        let glyph = RichText::new(icon::BLOCKED)
            .font(theme::icon_font(14.0))
            .color(if enabled {
                pal.text_dim
            } else {
                pal.text_faint
            });
        let mut b = Button::new((glyph, s.menu_no_probe)).frame_when_inactive(false);
        if t.no_probe {
            b = b.shortcut_text(
                RichText::new(icon::CHECK)
                    .font(theme::icon_font(12.0))
                    .color(pal.accent),
            );
        }
        let resp = ui
            .add_enabled(enabled, b)
            .on_hover_text(s.menu_no_probe_tip);
        crate::harness::probe(ui.ctx(), "menu-no-probe", resp.rect);
        if resp.clicked() {
            out = Some(Action::SetNoProbe(ip, !t.no_probe));
        }
    }
    if item(
        ui,
        "mark-known",
        icon::CHECK,
        s.menu_mark_known,
        t.new,
        None,
    ) {
        out = Some(Action::MarkKnown(ip));
    }
    if item(
        ui,
        "forget",
        icon::DELETE,
        s.menu_forget,
        t.known && !t.is_self,
        None,
    ) {
        out = Some(Action::AskForget(ip));
    }
    if out.is_some() {
        ui.close();
    }
    out
}

/// Shows [`host_menu`] as the context menu of `resp`.
pub fn attach_menu(
    resp: &egui::Response,
    tr: Tr,
    t: Option<&MenuTarget>,
    caps: MenuCaps,
) -> Option<Action> {
    let t = t?;
    let mut out = None;
    resp.context_menu(|ui| {
        out = host_menu(ui, tr, t, caps);
    });
    out
}
