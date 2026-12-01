//! Ring geometry: which addresses are shown, where every band sits, polar
//! coordinates and the O(1) hit test (SPEC.md §4.2, §4.4).
//!
//! Angles run clockwise from 12 o'clock (`0..TAU`), as in RingScan. A
//! *scene* is what one frame shows:
//!
//! * **Block** (a range of at most [`BLOCK`] addresses, or the /24 block
//!   of a larger range the view is zoomed into): slot `i` is address
//!   `first + i`, in address order clockwise, so `.255` meets `.0` at the
//!   top. Where each slot sits is the block's [`AngleMap`]: uniform
//!   (`i·τ/len .. (i+1)·τ/len`, slot `i` of a /24 at the address ending
//!   in `i`) or compact (hosts wide, empty runs thin; `layout.rs`). Bands
//!   from the center out: the disc, the quarter labels, latency, the main
//!   state band, four service sub-rings and the names.
//! * **Overview** (a range larger than [`BLOCK`]): the same angle per
//!   address, an inner ring of /24 blocks and an outer ring of host
//!   slivers. Blocks are the /24s the range touches, numbered from the
//!   /24 of its first address, so block `n` of `10.0.0.0/20` is
//!   `10.0.n.0/24`.
//!
//! Band radii are fractions of the outer radius `R = min(w, h)/2 − 12`.
//! The hit test turns a point into (radius, angle), the radius into a band
//! and the angle into a slot: one division (uniform, the overview) or a
//! binary search over the angle map's slot edges (compact); the
//! overview's host ring searches the rows (a binary search for the
//! nearest sliver within a few pixels). In the compact layout a run of
//! empty addresses is one target (`RingHit::Empty` of the address under
//! the pointer; [`Geometry::run_of`] gives the run).

use std::f32::consts::TAU;
use std::net::Ipv4Addr;

use eframe::egui::{Pos2, Rect, vec2};

use crate::model::NetView;

use super::RingHit;
use super::layout::AngleMap;

/// The most addresses one block (the full circle of slots) shows; larger
/// ranges get the overview.
pub const BLOCK: u32 = 256;

/// The center disc, as a fraction of R. The SPEC's 0.30 left the quarter
/// labels between the disc and the latency band no room; 0.28 gives
/// them ~12 pt at a typical R of 250.
pub const DISC: f32 = 0.28;
/// Radius of the quarter labels (".0 .64 .128 .192").
pub const QUARTER: f32 = 0.305;
/// The latency band.
pub const LATENCY: (f32, f32) = (0.33, 0.41);
/// The main state band.
pub const STATE: (f32, f32) = (0.43, 0.66);
/// The four service sub-rings together (Web, Remote, Files, Other from
/// the inside out).
pub const SERVICES: (f32, f32) = (0.68, 0.78);
/// Gap between two service sub-rings, as a fraction of R.
pub const SERVICE_GAP: f32 = 0.006;
/// Where the names start (they may run past R to the edge of the rect).
pub const NAMES: f32 = 0.80;
/// The overview's ring of /24 blocks (room for two lines of label).
pub const BLOCKS: (f32, f32) = (0.33, 0.62);
/// The overview's ring of host slivers. It reaches past the block
/// scene's service rings: the overview has no names, so it takes part of
/// their room instead of leaving it empty.
pub const HOSTS: (f32, f32) = (0.65, 0.90);
/// Names are drawn only at this R or more (SPEC.md §4.2).
pub const LABELS_MIN_R: f32 = 200.0;
/// How close (points) the pointer must be to an overview sliver to hit it.
pub const SLIVER_HIT_PX: f32 = 4.0;

/// A band of the ring (what a radius falls in).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Band {
    Disc,
    Latency,
    State,
    /// Service sub-ring `0..4` (Web, Remote, Files, Other).
    Service(u8),
    Names,
    /// Overview: the /24 blocks.
    Blocks,
    /// Overview: the host slivers.
    Hosts,
    /// Between bands or outside the ring.
    None,
}

/// The ring's geometry for one frame.
#[derive(Clone, Debug, PartialEq)]
pub struct Geometry {
    pub center: Pos2,
    /// Outer radius R.
    pub radius: f32,
    /// First address of the slots shown.
    pub first: u32,
    /// Number of slots (addresses) shown.
    pub len: u32,
    /// First address of the whole range (block numbers count from its /24).
    pub range_first: u32,
    /// Addresses in the whole range.
    pub range_len: u32,
    /// The rect the ring may draw into (labels stop at its edge).
    pub rect: Rect,
    /// Where the slots sit (uniform unless [`Geometry::with_map`] set a
    /// compact or blended map; the overview is always uniform).
    pub map: AngleMap,
}

impl Geometry {
    /// The geometry of `rect` for slots `first .. first + len` of the range
    /// `range_first .. range_first + range_len`.
    pub fn new(rect: Rect, first: u32, len: u32, range_first: u32, range_len: u32) -> Geometry {
        Geometry {
            center: rect.center(),
            radius: outer_radius(rect),
            first,
            len: len.max(1),
            range_first,
            range_len: range_len.max(1),
            rect,
            map: AngleMap::uniform(),
        }
    }

    /// The same geometry with the slots placed by `map` (a block only; a
    /// map of another length, or any map on the overview, leaves it
    /// uniform).
    pub fn with_map(mut self, map: AngleMap) -> Geometry {
        if !self.overview() && map.fits(self.len) {
            self.map = map;
        }
        self
    }

    /// The overview of a range larger than [`BLOCK`] (else one block).
    pub fn overview(&self) -> bool {
        self.len > BLOCK
    }

    /// A band as screen radii.
    pub fn band(&self, (a, b): (f32, f32)) -> (f32, f32) {
        (a * self.radius, b * self.radius)
    }

    /// Radii of service sub-ring `k` (0 = Web, innermost).
    pub fn service_ring(&self, k: usize) -> (f32, f32) {
        let (s0, s1) = SERVICES;
        let step = (s1 - s0 + SERVICE_GAP) / 4.0;
        let a = s0 + step * k as f32;
        ((a) * self.radius, (a + step - SERVICE_GAP) * self.radius)
    }

    /// Radius and clockwise angle from 12 o'clock (0..TAU) of a point.
    pub fn polar(&self, p: Pos2) -> (f32, f32) {
        let d = p - self.center;
        (d.length(), d.x.atan2(-d.y).rem_euclid(TAU))
    }

    /// The point at radius `r` and angle `a`.
    pub fn point(&self, r: f32, a: f32) -> Pos2 {
        let (s, c) = a.sin_cos();
        Pos2::new(self.center.x + r * s, self.center.y - r * c)
    }

    /// Angle of one slot in the uniform layout (`τ/len`; the overview's
    /// angle per address).
    pub fn slot_angle(&self) -> f32 {
        TAU / self.len as f32
    }

    /// The slot at angle `a` (O(1) uniform, O(log n) compact).
    pub fn slot_at(&self, a: f32) -> u32 {
        self.map.slot_at(self.len, a)
    }

    /// Start and end angle of a slot.
    pub fn slot_span(&self, slot: u32) -> (f32, f32) {
        self.map.span(self.len, slot)
    }

    /// The run of empty slots (first, last) that `slot` is part of, in the
    /// compact layout; `None` for a slot that draws a cell and for every
    /// slot of the uniform layout.
    pub fn run_of(&self, slot: u32) -> Option<(u32, u32)> {
        self.map.run_of(slot)
    }

    /// Start and end angle of slots `first..=last`.
    pub fn run_span(&self, (first, last): (u32, u32)) -> (f32, f32) {
        (self.slot_span(first).0, self.slot_span(last).1)
    }

    /// The address of a slot.
    pub fn addr(&self, slot: u32) -> Ipv4Addr {
        Ipv4Addr::from(self.first.wrapping_add(slot))
    }

    /// The slot of an address, if shown.
    pub fn slot_of(&self, ip: Ipv4Addr) -> Option<u32> {
        let i = u32::from(ip).checked_sub(self.first)?;
        (i < self.len).then_some(i)
    }

    /// The probe point of a slot: the middle of the main band (block) or
    /// of the host ring (overview).
    pub fn slot_point(&self, slot: u32) -> Pos2 {
        let (a0, a1) = self.slot_span(slot);
        let (r0, r1) = self.band(if self.overview() { HOSTS } else { STATE });
        self.point((r0 + r1) * 0.5, (a0 + a1) * 0.5)
    }

    /// The band at radius `r`. Gaps between bands belong to the nearer
    /// band, so the pointer never falls through a hairline.
    pub fn band_at(&self, r: f32) -> Band {
        let f = r / self.radius.max(1.0);
        if f <= DISC {
            return Band::Disc;
        }
        let mid = |a: f32, b: f32| (a + b) * 0.5;
        if self.overview() {
            return match f {
                f if f < BLOCKS.0 - 0.015 => Band::None,
                f if f < mid(BLOCKS.1, HOSTS.0) => Band::Blocks,
                f if f < HOSTS.1 + 0.02 => Band::Hosts,
                _ => Band::None,
            };
        }
        match f {
            f if f < 0.32 => Band::None,
            f if f < mid(LATENCY.1, STATE.0) => Band::Latency,
            f if f < mid(STATE.1, SERVICES.0) => Band::State,
            f if f < mid(SERVICES.1, NAMES) => {
                let step = (SERVICES.1 - SERVICES.0) / 4.0;
                let k = ((f - SERVICES.0).max(0.0) / step).floor().clamp(0.0, 3.0);
                Band::Service(k as u8)
            }
            f if f < 1.25 => Band::Names,
            _ => Band::None,
        }
    }

    /// The /24 of the range's first address.
    fn base(&self) -> u32 {
        self.range_first & !0xFF
    }

    /// Number of /24 blocks the whole range touches.
    pub fn block_count(&self) -> u32 {
        block_count(self.range_first, self.range_len)
    }

    /// The addresses of block `k` that are in the range (first, last).
    pub fn block_range(&self, k: u32) -> Option<(u32, u32)> {
        block_range(self.range_first, self.range_len, k)
    }

    /// The block an address belongs to.
    pub fn block_of(&self, addr: u32) -> u32 {
        (addr >> 8).wrapping_sub(self.base() >> 8)
    }

    /// Start and end angle of block `k` in this scene (the overview).
    pub fn block_span(&self, k: u32) -> Option<(f32, f32)> {
        let (s, e) = self.block_range(k)?;
        let sa = self.slot_angle();
        let a0 = s.checked_sub(self.first)? as f32 * sa;
        let a1 = (e - self.first + 1) as f32 * sa;
        Some((a0, a1.min(TAU)))
    }

    /// The block at angle `a` (overview, O(1)).
    pub fn block_at(&self, a: f32) -> u32 {
        self.block_of(self.first.wrapping_add(self.slot_at(a)))
    }

    /// What is at a point. O(1) except over the overview's host ring
    /// (a binary search over the rows).
    pub fn hit(&self, p: Pos2, view: &NetView) -> RingHit {
        let (r, a) = self.polar(p);
        match self.band_at(r) {
            Band::Disc => RingHit::Center,
            Band::None => RingHit::None,
            Band::Blocks => RingHit::Block(self.block_at(a)),
            Band::Hosts => match self.sliver_at(r, a, view) {
                Some(ip) => RingHit::Host(ip),
                None => RingHit::Block(self.block_at(a)),
            },
            Band::Names => {
                let slot = self.slot_at(a);
                let ip = self.addr(slot);
                match view.row(ip) {
                    Some(_) if self.run_of(slot).is_none() => RingHit::Host(ip),
                    _ => RingHit::None,
                }
            }
            Band::Latency | Band::State | Band::Service(_) => {
                let slot = self.slot_at(a);
                let ip = self.addr(slot);
                match view.row(ip) {
                    // A compact run is one gap: a row hidden in it (an
                    // offline known device the filter hides) is not a
                    // target of its own.
                    Some(_) if self.run_of(slot).is_none() => RingHit::Host(ip),
                    _ => RingHit::Empty(ip),
                }
            }
        }
    }

    /// The row nearest to angle `a` within [`SLIVER_HIT_PX`] (overview).
    fn sliver_at(&self, r: f32, a: f32, view: &NetView) -> Option<Ipv4Addr> {
        let rows = view.rows();
        let sa = self.slot_angle();
        let target = self.first as f64 + f64::from(a / sa);
        let tol = f64::from(SLIVER_HIT_PX / (r.max(1.0) * sa)).max(0.5);
        let i = rows.partition_point(|row| (u32::from(row.ip()) as f64 + 0.5) < target);
        [i.checked_sub(1), Some(i)]
            .into_iter()
            .flatten()
            .filter_map(|i| rows.get(i))
            .filter(|row| self.slot_of(row.ip()).is_some())
            .map(|row| (row, ((u32::from(row.ip()) as f64 + 0.5) - target).abs()))
            .filter(|&(_, d)| d <= tol)
            .min_by(|x, y| x.1.total_cmp(&y.1))
            .map(|(row, _)| row.ip())
    }

    /// The longest a radial label starting at radius `r0` on angle `a`
    /// may be, keeping `half_h` plus a margin from the rect's edges.
    pub fn label_room(&self, r0: f32, a: f32, half_h: f32) -> f32 {
        let inner = self.rect.shrink(half_h + 6.0);
        let start = self.point(r0, a);
        if !inner.contains(start) {
            return 0.0;
        }
        let (s, c) = a.sin_cos();
        let d = vec2(s, -c);
        let mut t = f32::INFINITY;
        if d.x > 1e-6 {
            t = t.min((inner.right() - start.x) / d.x);
        } else if d.x < -1e-6 {
            t = t.min((inner.left() - start.x) / d.x);
        }
        if d.y > 1e-6 {
            t = t.min((inner.bottom() - start.y) / d.y);
        } else if d.y < -1e-6 {
            t = t.min((inner.top() - start.y) / d.y);
        }
        t.max(0.0)
    }
}

/// Room the names get at least on the rect's narrow axis, points.
pub const NAME_ROOM: f32 = 56.0;

/// R for a rect: SPEC.md §4.2's `min(w, h)/2 − 12`, but while the ring is
/// big enough for names, small enough that a name at 3 or 9 o'clock (on
/// the narrow axis) still gets [`NAME_ROOM`] (never below
/// [`LABELS_MIN_R`]). In the default window the SPEC's R left the names on
/// the sides five characters.
pub fn outer_radius(rect: Rect) -> f32 {
    let half = rect.width().min(rect.height()) * 0.5;
    let spec = (half - 12.0).max(40.0);
    if spec < LABELS_MIN_R {
        return spec;
    }
    // label_room keeps half a line + 6 pt from the edge; names start 8 pt
    // past NAMES·R.
    let with_names = (half - 6.0 - 7.5 - 8.0 - NAME_ROOM) / NAMES;
    spec.min(with_names).max(LABELS_MIN_R)
}

/// Number of /24 blocks the range `first .. first + len` touches.
pub fn block_count(first: u32, len: u32) -> u32 {
    let last = first.saturating_add(len.max(1) - 1);
    (last >> 8) - (first >> 8) + 1
}

/// Addresses of block `k` of the range that are in the range.
pub fn block_range(first: u32, len: u32, k: u32) -> Option<(u32, u32)> {
    let last = first.saturating_add(len.max(1) - 1);
    let start = (first & !0xFF).checked_add(k.checked_mul(256)?)?;
    if start > last {
        return None;
    }
    Some((start.max(first), start.saturating_add(255).min(last)))
}

/// The slots shown for a range and zoom: `(first, len, range_first,
/// range_len)`: the whole range when it fits one block, else the overview
/// (`zoom` = `None`) or the zoomed /24 block.
pub fn slots(range_first: u32, range_len: u32, zoom: Option<u32>) -> (u32, u32, u32, u32) {
    match zoom.and_then(|b| block_range(range_first, range_len, b)) {
        Some((s, e)) if range_len > BLOCK => (s, e - s + 1, range_first, range_len),
        _ => (range_first, range_len, range_first, range_len),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui::pos2;

    fn rect() -> Rect {
        Rect::from_center_size(pos2(400.0, 300.0), vec2(424.0, 424.0))
    }

    pub(crate) fn geo(first: Ipv4Addr, len: u32) -> Geometry {
        let f = u32::from(first);
        Geometry::new(rect(), f, len, f, len)
    }

    #[test]
    fn radius_and_bands() {
        let g = geo(Ipv4Addr::new(192, 168, 77, 0), 256);
        assert!((g.radius - 200.0).abs() < 1e-3);
        // Bands go outward without overlapping.
        let order = [
            (0.0, DISC),
            LATENCY,
            STATE,
            g.service_ring(0),
            g.service_ring(1),
            g.service_ring(2),
            g.service_ring(3),
        ];
        let mut prev = 0.0f32;
        for (k, (a, b)) in order.into_iter().enumerate() {
            // service_ring returns radii, the rest fractions.
            let (a, b) = if k >= 3 {
                (a / g.radius, b / g.radius)
            } else {
                (a, b)
            };
            assert!(a >= prev - 1e-6 && b > a, "band {k}: {a}..{b} after {prev}");
            prev = b;
        }
        assert!(prev <= SERVICES.1 + 1e-5 && prev < NAMES);
        assert!(DISC < QUARTER && QUARTER < LATENCY.0);
        // Every band's middle maps back to it.
        let r = g.radius;
        assert_eq!(g.band_at(0.1 * r), Band::Disc);
        assert_eq!(g.band_at(0.37 * r), Band::Latency);
        assert_eq!(g.band_at(0.55 * r), Band::State);
        for k in 0..4 {
            let (a, b) = g.service_ring(k);
            assert_eq!(g.band_at((a + b) * 0.5), Band::Service(k as u8));
        }
        assert_eq!(g.band_at(0.9 * r), Band::Names);
        assert_eq!(g.band_at(2.0 * r), Band::None);
        // The gaps belong to a neighbor.
        assert_eq!(g.band_at(0.42 * r), Band::Latency);
        assert_eq!(g.band_at(0.425 * r), Band::State);
        // The overview has its own bands.
        let o = geo(Ipv4Addr::new(10, 0, 0, 0), 4096);
        assert!(o.overview() && !g.overview());
        assert_eq!(o.band_at(0.43 * r), Band::Blocks);
        assert_eq!(o.band_at(0.67 * r), Band::Hosts);
        assert_eq!(o.band_at(0.95 * r), Band::None);
    }

    #[test]
    fn slots_and_angles_round_trip() {
        let g = geo(Ipv4Addr::new(192, 168, 77, 0), 256);
        let r = 0.55 * g.radius;
        // Slot 0 at 12 o'clock, 64 at 3, 128 at 6, 192 at 9.
        for (slot, angle) in [
            (0u32, 0.0f32),
            (64, TAU / 4.0),
            (128, TAU / 2.0),
            (192, 0.75 * TAU),
        ] {
            let a = angle + g.slot_angle() * 0.5;
            let (rr, aa) = g.polar(g.point(r, a));
            assert!((rr - r).abs() < 0.01);
            assert_eq!(g.slot_at(aa), slot);
            assert_eq!(u32::from(g.addr(slot)) & 0xFF, slot);
        }
        let p = g.point(r, TAU / 4.0);
        assert!(p.x > g.center.x && (p.y - g.center.y).abs() < 0.01);
        for s in 0..256 {
            let (_, a) = g.polar(g.slot_point(s));
            assert_eq!(g.slot_at(a), s);
            let (a0, a1) = g.slot_span(s);
            assert!(a0 < a && a < a1);
        }
        // Angles at or past a full turn wrap.
        assert_eq!(g.slot_at(TAU), 0);
        assert_eq!(g.slot_at(TAU - 1e-4), 255);
        assert_eq!(g.slot_at(-0.001), 255);
        // A /26 fills the circle with 64 slots.
        let q = geo(Ipv4Addr::new(192, 168, 77, 64), 64);
        assert_eq!(q.slot_of(Ipv4Addr::new(192, 168, 77, 70)), Some(6));
        assert_eq!(q.slot_of(Ipv4Addr::new(192, 168, 77, 63)), None);
        assert_eq!(q.slot_of(Ipv4Addr::new(192, 168, 77, 128)), None);
    }

    #[test]
    fn blocks_follow_the_24s() {
        // An aligned /22: four whole blocks.
        let f = u32::from(Ipv4Addr::new(192, 168, 76, 0));
        assert_eq!(block_count(f, 1024), 4);
        assert_eq!(
            block_range(f, 1024, 1),
            Some((f + 256, f + 511)),
            "block 1 = 192.168.77.0/24"
        );
        assert_eq!(block_range(f, 1024, 4), None);
        // An unaligned range: partial first and last blocks.
        let s = u32::from(Ipv4Addr::new(10, 0, 0, 200));
        let len = 400; // 10.0.0.200 - 10.0.2.87
        assert_eq!(block_count(s, len), 3);
        assert_eq!(block_range(s, len, 0), Some((s, s + 55)));
        assert_eq!(block_range(s, len, 2).map(|r| r.1), Some(s + len - 1));
        // Zoom picks the block, a small range ignores it.
        let (first, n, rf, rl) = slots(f, 1024, Some(3));
        assert_eq!(
            (Ipv4Addr::from(first), n, rf, rl),
            (Ipv4Addr::new(192, 168, 79, 0), 256, f, 1024)
        );
        assert_eq!(slots(f, 1024, Some(9)), (f, 1024, f, 1024));
        assert_eq!(slots(f, 256, Some(2)), (f, 256, f, 256));
        assert_eq!(slots(f, 1024, None), (f, 1024, f, 1024));
        // Block spans tile the overview.
        let g = geo(Ipv4Addr::new(192, 168, 76, 0), 1024);
        let mut prev = 0.0;
        for k in 0..4 {
            let (a0, a1) = g.block_span(k).unwrap();
            assert!((a0 - prev).abs() < 1e-5);
            assert_eq!(g.block_at((a0 + a1) * 0.5), k);
            prev = a1;
        }
        assert!((prev - TAU).abs() < 1e-4);
    }

    #[test]
    fn label_room_stops_at_the_rect() {
        let g = geo(Ipv4Addr::new(192, 168, 77, 0), 256);
        let r0 = NAMES * g.radius;
        // To the right: from x = cx + r0 to the right edge minus margins.
        let right = g.label_room(r0, TAU / 4.0, 6.0);
        let want = g.rect.right() - 12.0 - (g.center.x + r0);
        assert!((right - want).abs() < 0.5, "{right} vs {want}");
        // Diagonals have more room than the axes in a square rect.
        assert!(g.label_room(r0, TAU / 8.0, 6.0) > right);
        // A start outside the rect has none.
        assert_eq!(g.label_room(3.0 * g.radius, 0.0, 6.0), 0.0);
    }
}
