//! The ring's tooltip (SPEC.md §4.3): a custom `Area` next to the pointer,
//! placed toward the side of the window with more room (RingScan's
//! pattern), with everything known about the host under it.

use std::net::Ipv4Addr;

use eframe::egui::{self, Align2, Color32, Frame, Id, Pos2, RichText, Stroke, Ui, vec2};
use lanring_core::host::HostState;

use crate::colors;
use crate::model::Row;
use crate::theme::{self, Pal, device};

use super::RingInput;
use super::geometry::Geometry;
use super::overview::BlockStats;
use super::scene::Look;

/// What the tooltip is about.
pub enum TipTarget<'a> {
    Host(&'a Row),
    /// An address without a row, or with a row the view hides (an offline
    /// known device while "show offline" is off).
    Empty(Ipv4Addr, Option<&'a Row>),
    /// A run of empty addresses of the compact layout (first, last), with
    /// the offline known devices the view hides in it.
    Run(Ipv4Addr, Ipv4Addr, Vec<&'a Row>),
    /// A /24 block of the overview.
    Block(u32),
}

/// The lines of a host's tooltip, in order (tests read them).
pub fn host_lines(r: &Row, inp: &RingInput<'_>) -> Vec<String> {
    let tr = inp.tr;
    let s = tr.s;
    let h = &r.host;
    let mut lines = Vec::new();
    if let Some(mac) = h.mac {
        let who = if mac.is_local_admin() {
            s.tip_private_mac.to_string()
        } else {
            r.vendor.unwrap_or("").to_string()
        };
        lines.push(if who.is_empty() {
            format!("MAC {mac}")
        } else {
            format!("MAC {mac} · {who}")
        });
    }
    let mut kind = tr.kind_name(h.kind).to_string();
    if h.is_self {
        kind = format!("{kind} · {}", s.this_pc);
    } else if h.is_gateway {
        kind = format!("{kind} · {}", s.gateway);
    }
    lines.push(kind);
    if h.state != HostState::OfflineKnown {
        lines.push(tr.tip_latency(h.rtt_ms, h.ttl));
        if let Some(by) = tr.tip_found_via(h.alive_by) {
            lines.push(by);
        }
    }
    if h.state != HostState::Alive {
        lines.push(tr.state_name(h.state, r.new).to_string());
    }
    let services = r.services();
    if !services.is_empty() {
        lines.push(tr.tip_services(&services));
    }
    for t in h
        .http
        .iter()
        .filter_map(|x| x.title.as_deref().map(|t| (x.port, t)))
        .take(3)
    {
        lines.push(tr.tip_title(t.1, t.0));
    }
    if let Some(u) = &h.upnp {
        let model: Vec<&str> = [&u.manufacturer, &u.model_name]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        if !model.is_empty() {
            lines.push(model.join(" "));
        }
    }
    let first = r.first_seen.map(|t| tr.short_date((inp.local_time)(t)));
    let last = if h.state == HostState::Alive && r.seen {
        None
    } else {
        r.last_seen.map(|t| tr.ago(inp.now_unix - t))
    };
    if let Some(l) = tr.tip_seen(first, last) {
        lines.push(l);
    }
    lines
}

/// Shows the tooltip for `target` near `pos`.
pub fn show(
    ctx: &egui::Context,
    pos: Pos2,
    target: TipTarget<'_>,
    inp: &RingInput<'_>,
    geo: &Geometry,
    stats: Option<&BlockStats>,
) {
    let pal = inp.pal;
    let screen = ctx.content_rect();
    let right = pos.x > screen.center().x + screen.width() * 0.05;
    let below = pos.y < screen.center().y + screen.height() * 0.2;
    let (pivot, offset) = match (right, below) {
        (false, true) => (Align2::LEFT_TOP, vec2(18.0, 20.0)),
        (true, true) => (Align2::RIGHT_TOP, vec2(-14.0, 20.0)),
        (false, false) => (Align2::LEFT_BOTTOM, vec2(18.0, -12.0)),
        (true, false) => (Align2::RIGHT_BOTTOM, vec2(-14.0, -12.0)),
    };
    egui::Area::new(Id::unique("ring-tooltip"))
        .order(egui::Order::Tooltip)
        .fixed_pos(pos + offset)
        .pivot(pivot)
        .interactable(false)
        .constrain(true)
        .show(ctx, |ui| {
            Frame::new()
                .fill(pal.card)
                .stroke(Stroke::new(1.0, pal.border))
                .corner_radius(8.0)
                .inner_margin(egui::Margin::symmetric(12, 10))
                .shadow(egui::Shadow {
                    offset: [0, 4],
                    blur: 14,
                    spread: 0,
                    color: pal.shadow,
                })
                .show(ui, |ui| {
                    ui.set_max_width(340.0);
                    ui.spacing_mut().item_spacing.y = 3.0;
                    match target {
                        TipTarget::Host(r) => host(ui, r, inp),
                        TipTarget::Empty(ip, known) => empty(ui, ip, known, inp),
                        TipTarget::Run(first, last, known) => run(ui, (first, last), &known, inp),
                        TipTarget::Block(k) => block(ui, k, inp, geo, stats),
                    }
                });
        });
}

fn title_row(
    ui: &mut Ui,
    glyph: &str,
    glyph_color: Color32,
    title: &str,
    pal: &Pal,
    pill: Option<&str>,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 7.0;
        ui.label(
            RichText::new(glyph)
                .font(theme::icon_font(15.0))
                .color(glyph_color),
        );
        ui.label(
            RichText::new(title)
                .font(theme::semibold(14.5))
                .color(pal.text),
        );
        if let Some(p) = pill {
            let color = colors::new_color(pal.dark);
            let galley = ui.painter().layout_no_wrap(
                p.to_string(),
                theme::semibold(10.0),
                colors::text_on(color),
            );
            let size = galley.size() + vec2(10.0, 3.0);
            let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
            ui.painter().rect_filled(rect, size.y * 0.5, color);
            ui.painter().galley(
                rect.center() - galley.size() * 0.5,
                galley,
                Color32::PLACEHOLDER,
            );
        }
    });
}

fn host(ui: &mut Ui, r: &Row, inp: &RingInput<'_>) {
    let pal = inp.pal;
    let tr = inp.tr;
    let look = Look {
        pal,
        mode: inp.color_mode,
        visible: None,
    };
    let color = look
        .row_color(r)
        .unwrap_or_else(|| colors::unknown_color(pal.dark));
    let pill = (r.new && r.host.state != HostState::OfflineKnown).then_some(tr.s.new_pill);
    title_row(
        ui,
        device::glyph(r.host.kind),
        color,
        &r.ip().to_string(),
        pal,
        pill,
    );
    if let Some(name) = r.name.as_deref().filter(|n| !n.is_empty()) {
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.label(
                RichText::new(name)
                    .font(theme::semibold(13.0))
                    .color(pal.text),
            );
            ui.label(
                RichText::new(tr.name_source(r.name_source))
                    .size(12.0)
                    .color(pal.text_faint),
            );
        });
    }
    ui.add_space(1.0);
    for l in host_lines(r, inp) {
        ui.label(RichText::new(l).size(12.5).color(pal.text_dim));
    }
}

fn empty(ui: &mut Ui, ip: Ipv4Addr, known: Option<&Row>, inp: &RingInput<'_>) {
    let pal = inp.pal;
    let tr = inp.tr;
    title_row(
        ui,
        device::UNKNOWN,
        pal.text_faint,
        &ip.to_string(),
        pal,
        None,
    );
    ui.label(
        RichText::new(tr.s.no_response)
            .size(12.5)
            .color(pal.text_dim),
    );
    if let Some(r) = known {
        let name = r
            .name
            .clone()
            .unwrap_or_else(|| tr.kind_name(r.host.kind).to_string());
        let ago = r.last_seen.map(|t| tr.ago(inp.now_unix - t));
        ui.label(
            RichText::new(tr.known_device(&name, ago.as_deref()))
                .size(12.5)
                .color(pal.text_faint),
        );
    }
}

/// How many hidden known devices a run's tooltip lists.
const RUN_KNOWN_MAX: usize = 3;

/// "192.168.77.60 – .99" (the last address shortened to what differs
/// when both are in one /24).
pub fn run_title(first: Ipv4Addr, last: Ipv4Addr) -> String {
    let (a, b) = (first.octets(), last.octets());
    if a[..3] == b[..3] {
        format!("{first} – .{}", b[3])
    } else {
        format!("{first} – {last}")
    }
}

/// The lines under a run's title (tests read them): "no response · 40
/// addresses", then the known devices hidden in it.
pub fn run_lines(
    (first, last): (Ipv4Addr, Ipv4Addr),
    known: &[&Row],
    inp: &RingInput<'_>,
) -> Vec<String> {
    let tr = inp.tr;
    let n = u64::from(u32::from(last).saturating_sub(u32::from(first))) + 1;
    let mut lines = vec![format!("{} · {}", tr.s.no_response, tr.n_addresses(n))];
    for r in known.iter().take(RUN_KNOWN_MAX) {
        let name = r
            .name
            .clone()
            .unwrap_or_else(|| tr.kind_name(r.host.kind).to_string());
        let ago = r.last_seen.map(|t| tr.ago(inp.now_unix - t));
        lines.push(format!(
            "{} · {}",
            octet_of(r.ip()),
            tr.known_device(&name, ago.as_deref())
        ));
    }
    if known.len() > RUN_KNOWN_MAX {
        lines.push("…".to_string());
    }
    lines
}

/// ".23"
fn octet_of(ip: Ipv4Addr) -> String {
    format!(".{}", ip.octets()[3])
}

fn run(ui: &mut Ui, span: (Ipv4Addr, Ipv4Addr), known: &[&Row], inp: &RingInput<'_>) {
    let pal = inp.pal;
    title_row(
        ui,
        device::UNKNOWN,
        pal.text_faint,
        &run_title(span.0, span.1),
        pal,
        None,
    );
    for (k, l) in run_lines(span, known, inp).into_iter().enumerate() {
        let color = if k == 0 { pal.text_dim } else { pal.text_faint };
        ui.label(RichText::new(l).size(12.5).color(color));
    }
}

fn block(ui: &mut Ui, k: u32, inp: &RingInput<'_>, geo: &Geometry, stats: Option<&BlockStats>) {
    let pal = inp.pal;
    let tr = inp.tr;
    let Some((s, e)) = geo.block_range(k) else {
        return;
    };
    let o = Ipv4Addr::from(s & !0xFF).octets();
    title_row(
        ui,
        theme::icon::NETWORK,
        pal.accent,
        &format!("{}.{}.{}.0/24", o[0], o[1], o[2]),
        pal,
        None,
    );
    if (e - s + 1) < 256 {
        ui.label(
            RichText::new(format!("{} – {}", Ipv4Addr::from(s), Ipv4Addr::from(e)))
                .size(12.0)
                .color(pal.text_faint),
        );
    }
    let online = stats
        .and_then(|x| x.online.get(k as usize))
        .copied()
        .unwrap_or(0);
    let new = stats
        .and_then(|x| x.new.get(k as usize))
        .copied()
        .unwrap_or(0);
    let mut line = tr.online_count(u64::from(online));
    if new > 0 {
        line = format!("{line} · {}", tr.n_new(u64::from(new)));
    }
    ui.label(RichText::new(line).size(12.5).color(pal.text_dim));
    ui.label(
        RichText::new(tr.s.ring_zoom_in_tip)
            .size(12.0)
            .color(pal.text_faint),
    );
}
