//! The arcs of one block (SPEC.md §4.2): the tracks, and for every host row
//! a latency cell, the main state cell and four service cells.
//!
//! Arcs are built in the scene's own angles (the slot spans of the
//! geometry's angle map: uniform or compact) with screen radii; every
//! band of a host (latency, main, services) uses the same span. The cached mesh of a frame at rest is built from them
//! directly; during a zoom animation they are mapped into the overview's
//! angles first (`mesh::ZoomMap`), and the [`Role::Host`] cells slide
//! between the overview's host ring and the main band.

use eframe::egui::{Color32, Pos2, Shape};
use lanring_core::host::HostState;
use lanring_core::ports::{ServiceClass, class_of};

use crate::colors;
use crate::model::{NetView, Row};
use crate::settings::ColorMode;
use crate::theme::Pal;

use super::geometry::{Geometry, LATENCY, NAMES, STATE};
use super::mesh::{DrawArc, Fill};

/// What an arc stands for, for the zoom animation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A host's main cell (block) or sliver (overview): moves between the
    /// two scenes instead of fading.
    Host,
    /// Everything else: fades in or out.
    Other,
}

/// One arc of a scene.
#[derive(Clone, Copy, Debug)]
pub struct SceneArc {
    pub arc: DrawArc,
    pub role: Role,
    /// The address the arc belongs to (0 for tracks and blocks).
    pub addr: u32,
}

/// How rows are colored this frame.
pub struct Look<'a> {
    pub pal: &'a Pal,
    pub mode: ColorMode,
    /// Rows that pass the filter, aligned with `view.rows()`; `None` = all.
    pub visible: Option<&'a [bool]>,
}

impl Look<'_> {
    /// Whether row `i` passes the filter.
    pub fn shown(&self, i: usize) -> bool {
        self.visible
            .is_none_or(|v| v.get(i).copied().unwrap_or(false))
    }

    /// The opaque version of `c` for a row filtered out: faded toward the
    /// background, so the matches stand out.
    pub fn dim(&self, c: Color32) -> Color32 {
        colors::mix(colors::over(c, self.pal.bg), self.pal.bg, 0.8)
    }

    /// A row's main color (`None` = no response: drawn as the track).
    pub fn row_color(&self, r: &Row) -> Option<Color32> {
        let dark = self.pal.dark;
        match self.mode {
            _ if r.host.state == HostState::NoResponse => None,
            ColorMode::Type if r.host.is_self => Some(colors::self_color(dark)),
            ColorMode::Type if r.host.is_gateway => Some(colors::gateway_color(dark)),
            ColorMode::Type => Some(colors::kind_color(r.host.kind, dark)),
            ColorMode::State => colors::state_color(r.host.state, r.new, dark),
        }
    }

    /// The neutral ink lit service cells are toned with.
    pub fn ink(&self) -> Color32 {
        let p = self.pal;
        colors::mix(p.bg, p.text, if p.dark { 0.66 } else { 0.58 })
    }

    /// The color of a lit service cell of a host drawn in `c`: a softer
    /// echo of the host's color (toward the background, so pastel in the
    /// light theme and deeper in the dark one), so the cells read as
    /// belonging to the bar under them without competing with it.
    pub fn service_ink(&self, c: Color32) -> Color32 {
        let p = self.pal;
        colors::mix(
            colors::over(c, p.bg),
            p.bg,
            if p.dark { 0.22 } else { 0.30 },
        )
    }

    /// The track of a service sub-ring (an unlit cell).
    pub fn service_track(&self) -> Color32 {
        colors::track_color(self.pal.dark).gamma_multiply(0.75)
    }

    /// The latency band's track (fainter than the main band's).
    pub fn latency_track(&self) -> Color32 {
        colors::track_color(self.pal.dark).gamma_multiply(0.6)
    }
}

/// The rows whose addresses are in `first .. first + len` (indices into
/// `view.rows()`, which is sorted by address).
pub fn rows_in(view: &NetView, first: u32, len: u32) -> std::ops::Range<usize> {
    let rows = view.rows();
    let end = u64::from(first) + u64::from(len);
    let a = rows.partition_point(|r| u32::from(r.ip()) < first);
    let b = rows.partition_point(|r| u64::from(u32::from(r.ip())) < end);
    a..b.max(a)
}

/// The hairline between two slots: about a third of a slot at the inner
/// edge of the main band, between 0.5 and 1 point.
pub fn slot_gap(geo: &Geometry) -> f32 {
    let px = geo.slot_angle() * STATE.0 * geo.radius;
    (px * 0.3).clamp(0.5, 1.0)
}

/// The service classes a host has open, as a bit per
/// [`ServiceClass::index`].
pub fn service_bits(r: &Row) -> u8 {
    r.host
        .open_ports()
        .fold(0u8, |m, p| m | 1 << class_of(p).index())
}

/// Radius of the "new" dot (just outside the service rings).
pub fn new_dot_radius(geo: &Geometry) -> f32 {
    NAMES * geo.radius + 2.0
}

/// How far a host's cells reach into an empty neighbouring slot, as a
/// share of a slot. A /24 slot is ~3 pt wide at the main band's inner
/// edge; reaching into free neighbours makes a lone host a readable bar
/// while runs of hosts keep their exact slots (the middle of every cell
/// stays on its address).
pub const SPREAD: f32 = 0.3;

/// Whether row `i` draws a cell (alive, unconfirmed, or an offline known
/// device that passes the filter).
fn draws(look: &Look<'_>, r: &Row, i: usize) -> bool {
    match r.host.state {
        HostState::NoResponse => false,
        HostState::OfflineKnown => look.shown(i),
        _ => true,
    }
}

/// Which of the `len` slots from `first` draw a cell: the mask the
/// compact layout makes room for (`layout::AngleMap::compact`) and the
/// spread into free neighbours looks at.
pub fn occupied(view: &NetView, first: u32, len: u32, look: &Look<'_>) -> Vec<bool> {
    let mut taken = vec![false; len as usize];
    for i in rows_in(view, first, len) {
        let Some(r) = view.rows().get(i) else {
            continue;
        };
        let slot = u32::from(r.ip()).wrapping_sub(first) as usize;
        if draws(look, r, i)
            && let Some(t) = taken.get_mut(slot)
        {
            *t = true;
        }
    }
    taken
}

/// The arcs of one block and its extra shapes (the "new" dots; outlines
/// come from `mesh::build_mesh`).
pub fn block_arcs(view: &NetView, geo: &Geometry, look: &Look<'_>) -> (Vec<SceneArc>, Vec<Shape>) {
    let dark = look.pal.dark;
    let tau = std::f32::consts::TAU;
    let (l0, l1) = geo.band(LATENCY);
    let (s0, s1) = geo.band(STATE);
    let rings: Vec<(f32, f32)> = (0..4).map(|k| geo.service_ring(k)).collect();
    let other = |arc: DrawArc| SceneArc {
        arc,
        role: Role::Other,
        addr: 0,
    };
    let mut out = vec![
        other(DrawArc::solid(0.0, tau, l0, l1, look.latency_track())),
        other(DrawArc::solid(0.0, tau, s0, s1, colors::track_color(dark))),
    ];
    for &(r0, r1) in &rings {
        out.push(other(DrawArc::solid(
            0.0,
            tau,
            r0,
            r1,
            look.service_track(),
        )));
    }
    let range = rows_in(view, geo.first, geo.len);
    // Which slots draw a cell (for the spread into free neighbours).
    let taken = occupied(view, geo.first, geo.len, look);
    // Not across 12 o'clock (the zoom maps angles outside 0..τ to its
    // edges).
    let free = |slot: i64| -> bool {
        usize::try_from(slot)
            .ok()
            .and_then(|s| taken.get(s))
            .is_some_and(|t| !t)
    };
    let mut extra = Vec::new();
    let gap = slot_gap(geo);
    for i in range {
        let r = &view.rows()[i];
        let Some(slot) = geo.slot_of(r.ip()) else {
            continue;
        };
        if !draws(look, r, i) {
            continue;
        }
        let Some(mut color) = look.row_color(r) else {
            continue;
        };
        let shown = look.shown(i);
        if !shown {
            color = look.dim(color);
        }
        let (mut a0, mut a1) = geo.slot_span(slot);
        // Only for slots narrower than ~8 pt (a /24 in the uniform
        // layout); a /26's slots and the compact layout's hosts are wide
        // enough. A share of the neighbour's own width, so a compact run
        // (thin already) gives next to nothing.
        if (a1 - a0) * s0 < 8.0 && geo.len > 2 {
            if free(i64::from(slot) - 1) {
                let (n0, n1) = geo.slot_span(slot.saturating_sub(1));
                a0 -= SPREAD * (n1 - n0);
            }
            if free(i64::from(slot) + 1) {
                let (n0, n1) = geo.slot_span(slot + 1);
                a1 += SPREAD * (n1 - n0);
            }
        }
        let addr = u32::from(r.ip());
        let cell = |r0: f32, r1: f32, color: Color32, fill: Fill| DrawArc {
            a0,
            a1,
            r0,
            r1,
            color,
            fill,
            gap,
        };
        // Main cell.
        let main = match r.host.state {
            HostState::Unconfirmed => cell(s0, s1, color, Fill::Stripes(color.gamma_multiply(0.3))),
            HostState::OfflineKnown => cell(
                s0,
                s1,
                color.gamma_multiply(if dark { 0.16 } else { 0.12 }),
                Fill::Outlined(color),
            ),
            _ => cell(s0, s1, color, Fill::Solid),
        };
        out.push(SceneArc {
            arc: main,
            role: Role::Host,
            addr,
        });
        if r.host.state == HostState::OfflineKnown {
            continue;
        }
        // Latency: the ramp, gray when only ARP answered.
        let mut lc = colors::latency_color(r.host.rtt_ms, dark);
        if !shown {
            lc = look.dim(lc);
        }
        out.push(SceneArc {
            arc: cell(l0, l1, lc, Fill::Solid),
            role: Role::Other,
            addr,
        });
        // Service cells: lit where a port of the class is open (the
        // rings' tracks stand for the rest).
        let bits = service_bits(r);
        for (k, &(r0, r1)) in rings.iter().enumerate() {
            if bits & (1 << ServiceClass::ALL[k].index()) == 0 {
                continue;
            }
            let c = if shown {
                look.service_ink(color)
            } else {
                look.dim(look.ink())
            };
            out.push(SceneArc {
                arc: cell(r0, r1, c, Fill::Solid),
                role: Role::Other,
                addr,
            });
        }
        // New: an accent dot outside the band (Type mode; the State mode
        // colors new devices instead).
        if r.new && look.mode == ColorMode::Type && shown {
            let (m0, m1) = geo.slot_span(slot);
            let p = geo.point(new_dot_radius(geo), (m0 + m1) * 0.5);
            extra.push(new_dot(p, look.pal));
        }
    }
    (out, extra)
}

/// The "new" dot with a ring of background around it.
pub fn new_dot(p: Pos2, pal: &Pal) -> Shape {
    Shape::circle_filled(p, 2.6, colors::new_color(pal.dark))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{KnownCtx, NetView};
    use crate::theme;
    use eframe::egui::{Rect, pos2, vec2};
    use lanring_core::host::{AliveBy, Host, PortState};
    use lanring_engine::ScanEvent;
    use std::net::Ipv4Addr;

    /// A view of 192.168.77.0/24 with a few hand-made hosts.
    pub(crate) fn small_view() -> NetView {
        let mut v = NetView::new();
        let ctx = KnownCtx {
            network: None,
            flag_new: false,
            now: 0,
        };
        v.begin();
        v.apply(
            ScanEvent::Started {
                network: None,
                range: "192.168.77.0/24".parse().unwrap(),
                link: lanring_engine::LinkScope::OnLink,
                batches: 1,
                addresses: 254,
            },
            &ctx,
            0.0,
        );
        for (last, state, ports) in [
            (1u8, HostState::Alive, &[80u16, 443][..]),
            (7, HostState::Alive, &[22, 445][..]),
            (8, HostState::Unconfirmed, &[][..]),
            (20, HostState::Alive, &[9100][..]),
        ] {
            let mut h = Host::new(Ipv4Addr::new(192, 168, 77, last));
            h.state = state;
            h.alive_by = AliveBy::ARP;
            for &p in ports {
                h.merge_port(p, PortState::Open, Some(1.0));
            }
            v.apply(ScanEvent::HostFound(h), &ctx, 0.0);
        }
        v
    }

    #[test]
    fn block_scene_has_tracks_cells_and_services() {
        let v = small_view();
        let rect = Rect::from_center_size(pos2(300.0, 300.0), vec2(524.0, 524.0));
        let f = u32::from(Ipv4Addr::new(192, 168, 77, 0));
        let geo = Geometry::new(rect, f, 256, f, 256);
        let pal = theme::pal(false);
        let look = Look {
            pal: &pal,
            mode: ColorMode::Type,
            visible: None,
        };
        let (arcs, _) = block_arcs(&v, &geo, &look);
        // Six tracks; per host a main cell and a latency cell, plus one per
        // open service class (web; remote + files; none; other).
        assert_eq!(arcs.len(), 6 + 4 * 2 + 1 + 2 + 1);
        let hosts: Vec<&SceneArc> = arcs.iter().filter(|a| a.role == Role::Host).collect();
        assert_eq!(hosts.len(), 4);
        assert!(matches!(hosts[2].arc.fill, Fill::Stripes(_)));
        // The host at .7 sits in slot 7, reaching into the free .6 but not
        // into the taken .8.
        let (a0, a1) = geo.slot_span(7);
        let sa = geo.slot_angle();
        assert!((hosts[1].arc.a0 - (a0 - SPREAD * sa)).abs() < 1e-6);
        assert!((hosts[1].arc.a1 - a1).abs() < 1e-6);
        // Service bits: web for .1, remote + files for .7, other for .20.
        let bits: Vec<u8> = v.rows().iter().map(service_bits).collect();
        assert_eq!(bits, vec![0b0001, 0b0110, 0, 0b1000]);
        // A filter dims the rows that do not pass.
        let vis = [true, false, true, true];
        let look = Look {
            visible: Some(&vis),
            ..look
        };
        let (dimmed, _) = block_arcs(&v, &geo, &look);
        let main = |arcs: &[SceneArc], k: usize| {
            arcs.iter()
                .filter(|a| a.role == Role::Host)
                .nth(k)
                .unwrap()
                .arc
                .color
        };
        assert_eq!(main(&arcs, 0), main(&dimmed, 0));
        assert_ne!(main(&arcs, 1), main(&dimmed, 1));
        // rows_in picks a sub-range.
        assert_eq!(rows_in(&v, f + 2, 10), 1..3);
        assert_eq!(rows_in(&v, f + 21, 100), 4..4);
    }
}
