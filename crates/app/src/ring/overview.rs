//! The overview of a range larger than one block (SPEC.md §4.4): an inner
//! ring of /24 blocks shaded by how many hosts are online in each, and an
//! outer ring of host slivers (at least ~1 pt wide) in their colors, so a
//! /16 draws one arc per block plus one per row, never one per address.

use std::f32::consts::TAU;

use eframe::egui::{Color32, Shape};
use lanring_core::host::HostState;

use crate::colors;
use crate::model::NetView;

use super::geometry::{BLOCKS, Geometry, HOSTS};
use super::mesh::DrawArc;
use super::scene::{Look, Role, SceneArc, new_dot, rows_in};

/// Narrowest a host sliver is drawn, points at its outer edge.
pub const SLIVER_MIN_PX: f32 = 1.2;

/// Blocks at most this wide (points, at the inner edge of the block ring)
/// are drawn without hairlines, and runs of empty ones as one arc.
const NARROW_BLOCK_PX: f32 = 3.0;

/// Per-block numbers of the overview.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockStats {
    /// Online hosts per block.
    pub online: Vec<u32>,
    /// New devices per block.
    pub new: Vec<u32>,
}

impl BlockStats {
    /// Counts the rows of the range per block.
    pub fn of(view: &NetView, geo: &Geometry) -> BlockStats {
        let n = geo.block_count() as usize;
        let mut s = BlockStats {
            online: vec![0; n],
            new: vec![0; n],
        };
        for r in &view.rows()[rows_in(view, geo.range_first, geo.range_len)] {
            let k = geo.block_of(u32::from(r.ip())) as usize;
            if k >= n {
                continue;
            }
            if r.host.state == HostState::Alive {
                s.online[k] += 1;
            }
            if r.new && r.host.state != HostState::OfflineKnown {
                s.new[k] += 1;
            }
        }
        s
    }

    /// The most online hosts in one block.
    pub fn max_online(&self) -> u32 {
        self.online.iter().copied().max().unwrap_or(0)
    }
}

/// The fill of a block with `online` hosts out of the busiest block's
/// `max`: the track when empty, else the accent mixed into the background
/// by the square root of the share (a block with a few hosts still shows).
pub fn block_color(online: u32, max: u32, look: &Look<'_>) -> Color32 {
    let p = look.pal;
    if online == 0 {
        return colors::over(colors::track_color(p.dark), p.bg);
    }
    let t = (online as f32 / max.max(1) as f32).sqrt();
    let (lo, hi) = if p.dark { (0.12, 0.42) } else { (0.08, 0.40) };
    colors::mix(p.bg, p.accent, lo + (hi - lo) * t)
}

/// The arcs of the overview and its extra shapes (the "new" dots).
pub fn overview_arcs(
    view: &NetView,
    geo: &Geometry,
    look: &Look<'_>,
    stats: &BlockStats,
) -> (Vec<SceneArc>, Vec<Shape>) {
    let pal = look.pal;
    let (b0, b1) = geo.band(BLOCKS);
    let (h0, h1) = geo.band(HOSTS);
    let max = stats.max_online();
    let mut out = Vec::with_capacity(stats.online.len() + view.rows().len() + 1);
    out.push(SceneArc {
        arc: DrawArc::solid(0.0, TAU, h0, h1, colors::track_color(pal.dark)),
        role: Role::Other,
        addr: 0,
    });
    // Narrow blocks (a /16 has 256 of ~2 pt) get no hairlines, and runs of
    // empty ones merge into one arc: a smooth track instead of a hatched
    // texture, with the busy blocks standing out of it.
    let mut run: Option<(f32, f32)> = None;
    let track = |(a0, a1): (f32, f32)| SceneArc {
        arc: DrawArc::solid(a0, a1, b0, b1, block_color(0, max, look)),
        role: Role::Other,
        addr: 0,
    };
    for k in 0..geo.block_count() {
        let Some((a0, a1)) = geo.block_span(k) else {
            continue;
        };
        let px = (a1 - a0) * b0;
        let online = stats.online.get(k as usize).copied().unwrap_or(0);
        if px <= NARROW_BLOCK_PX {
            if online == 0 {
                run = Some(run.map_or((a0, a1), |(r0, _)| (r0, a1)));
                continue;
            }
            if let Some(r) = run.take() {
                out.push(track(r));
            }
        }
        // A hairline between blocks wide enough for one.
        let gap = if px > 6.0 {
            2.0
        } else if px > NARROW_BLOCK_PX {
            0.75
        } else {
            0.0
        };
        out.push(SceneArc {
            arc: DrawArc {
                gap,
                ..DrawArc::solid(a0, a1, b0, b1, block_color(online, max, look))
            },
            role: Role::Other,
            addr: 0,
        });
    }
    if let Some(r) = run {
        out.push(track(r));
    }
    let mut extra = Vec::new();
    let dot_r = h1 + 5.0;
    for i in rows_in(view, geo.first, geo.len) {
        let r = &view.rows()[i];
        let Some(slot) = geo.slot_of(r.ip()) else {
            continue;
        };
        let Some(mut color) = look.row_color(r) else {
            continue;
        };
        match r.host.state {
            HostState::Unconfirmed => color = colors::mix(color, pal.bg, 0.45),
            HostState::OfflineKnown => color = colors::mix(color, pal.bg, 0.6),
            _ => {}
        }
        let shown = look.shown(i);
        if !shown {
            color = look.dim(color);
        }
        let (a0, a1) = geo.slot_span(slot);
        out.push(SceneArc {
            arc: DrawArc::solid(a0, a1, h0, h1, color).widened(SLIVER_MIN_PX),
            role: Role::Host,
            addr: u32::from(r.ip()),
        });
        if r.new && shown && look.mode == crate::settings::ColorMode::Type {
            extra.push(new_dot(geo.point(dot_r, (a0 + a1) * 0.5), pal));
        }
    }
    (out, extra)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::KnownCtx;
    use crate::settings::ColorMode;
    use crate::theme;
    use eframe::egui::{Rect, pos2, vec2};
    use lanring_core::host::{AliveBy, Host};
    use lanring_engine::ScanEvent;
    use std::net::Ipv4Addr;

    /// A view of `range` with alive hosts at the given offsets.
    pub(crate) fn view_with(range: &str, offsets: impl IntoIterator<Item = u32>) -> NetView {
        let spec: lanring_core::addr::RangeSpec = range.parse().unwrap();
        let first = u32::from(spec.first());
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
                link: lanring_engine::LinkScope::OnLink,
                batches: 1,
                addresses: spec.size() as u32,
            },
            &ctx,
            0.0,
        );
        for (n, off) in offsets.into_iter().enumerate() {
            let mut h = Host::new(Ipv4Addr::from(first + off));
            h.state = HostState::Alive;
            h.alive_by = AliveBy::ARP;
            h.kind = lanring_core::host::DeviceKind::ALL[n % 15];
            v.apply(ScanEvent::HostFound(h), &ctx, 0.0);
        }
        v
    }

    #[test]
    fn overview_shades_blocks_and_draws_slivers() {
        let v = view_with("10.0.0.0/22", [1, 2, 3, 300, 1023]);
        let rect = Rect::from_center_size(pos2(300.0, 300.0), vec2(524.0, 524.0));
        let f = u32::from(Ipv4Addr::new(10, 0, 0, 0));
        let geo = Geometry::new(rect, f, 1024, f, 1024);
        let stats = BlockStats::of(&v, &geo);
        assert_eq!(stats.online, vec![3, 1, 0, 1]);
        assert_eq!(stats.max_online(), 3);
        let pal = theme::pal(true);
        let look = Look {
            pal: &pal,
            mode: ColorMode::Type,
            visible: None,
        };
        let (arcs, _) = overview_arcs(&v, &geo, &look, &stats);
        // The track, four blocks and five slivers.
        assert_eq!(arcs.len(), 1 + 4 + 5);
        let slivers: Vec<_> = arcs.iter().filter(|a| a.role == Role::Host).collect();
        assert_eq!(slivers.len(), 5);
        for s in &slivers {
            let w = (s.arc.a1 - s.arc.a0) * s.arc.r1;
            assert!(w >= SLIVER_MIN_PX - 1e-3, "sliver {w} pt");
        }
        // Busier blocks are further from the background; empty ones are
        // the track.
        let c3 = block_color(3, 3, &look);
        let c1 = block_color(1, 3, &look);
        let c0 = block_color(0, 3, &look);
        let lum = |c| colors::luminance(c);
        assert!(
            lum(c3) > lum(c1) && lum(c1) > lum(c0),
            "dark theme gets lighter"
        );
        assert_eq!(c0, colors::over(colors::track_color(true), pal.bg));
    }

    #[test]
    fn a_16_merges_its_empty_blocks() {
        // Hosts in blocks 3 and 4 and in block 200 of a /16.
        let v = view_with("10.0.0.0/16", [3 * 256 + 1, 4 * 256 + 9, 200 * 256 + 7]);
        let rect = Rect::from_center_size(pos2(300.0, 300.0), vec2(524.0, 524.0));
        let f = u32::from(Ipv4Addr::new(10, 0, 0, 0));
        let geo = Geometry::new(rect, f, 65536, f, 65536);
        let stats = BlockStats::of(&v, &geo);
        let pal = theme::pal(false);
        let look = Look {
            pal: &pal,
            mode: ColorMode::Type,
            visible: None,
        };
        let (arcs, _) = overview_arcs(&v, &geo, &look, &stats);
        let blocks: Vec<_> = arcs
            .iter()
            .filter(|a| a.role == Role::Other)
            .skip(1)
            .map(|a| a.arc)
            .collect();
        // Empty 0..=2, block 3, block 4, empty 5..=199, block 200, empty
        // 201..=255; no hairlines, and together they close the circle.
        assert_eq!(blocks.len(), 6);
        assert!(blocks.iter().all(|b| b.gap == 0.0));
        let sa = geo.slot_angle();
        assert!((blocks[0].a1 - 3.0 * 256.0 * sa).abs() < 1e-4);
        assert!((blocks[3].a0 - 5.0 * 256.0 * sa).abs() < 1e-4);
        assert!((blocks[3].a1 - 200.0 * 256.0 * sa).abs() < 1e-4);
        let total: f32 = blocks.iter().map(|b| b.a1 - b.a0).sum();
        assert!((total - TAU).abs() < 1e-3);
        assert_eq!(blocks[1].color, block_color(1, 1, &look));
    }
}
