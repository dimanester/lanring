//! The angle map of one block: where every slot sits on the circle.
//!
//! **Uniform** gives every address the same angle (`τ/len`, 1.40625° on a
//! /24), SPEC.md §4.2 as written. Forty hosts among 254 addresses then
//! read as thin scattered strokes.
//!
//! **Compact** (the default, Settings › Ring layout) keeps the address
//! order but gives the angle to what is there: every slot that draws a
//! cell (alive, unconfirmed, or an offline known device that shows) gets
//! the same generous angle, and every run of empty addresses shrinks to a
//! thin gap of
//!
//! ```text
//! min(L, RUN_MIN + RUN_SHARE·L) uniform slots   (L = the run's length)
//! ```
//!
//! so a lone missing address stays a one-slot gap, and a stretch of 40
//! empty addresses stays clearly wider than one of 4 (9 slots against
//! 1.8): the big empty stretches and the order of the addresses remain
//! visible, the hosts become segments. A host never gets more than
//! [`HOST_MAX`] (a sparse network does not turn into three giant arcs):
//! the angle left over goes back to the runs, which then blend toward
//! their uniform width. With no host at all, or no empty address, compact
//! is uniform.
//!
//! The map is a table of `len + 1` slot edges from 0 to τ (non-decreasing),
//! so a slot's span is two lookups and the slot at an angle one binary
//! search (O(log n), 8 steps on a /24). The overview of a larger range and
//! the uniform layout need no table (`edges` is `None`, one division).
//!
//! Changes animate: [`AngleMap::lerp`] blends two maps slot edge by slot
//! edge, which stays monotonic, so cells slide and grow instead of
//! jumping (see `RingState` in `mod.rs`).

use std::f32::consts::TAU;
use std::sync::Arc;

/// A run of `L` empty addresses gets at least this many uniform slots
/// (or `L`, when shorter): one slot of gap is ~3 pt at the main band.
pub const RUN_MIN: f32 = 1.0;
/// …plus this share of its uniform width, so long runs stay longer than
/// short ones.
pub const RUN_SHARE: f32 = 0.2;
/// The widest a host's slot gets in the compact layout (10°, radians).
pub const HOST_MAX: f32 = 10.0 * std::f32::consts::PI / 180.0;
/// How long a change of the layout (or of the hosts it makes room for)
/// takes, seconds.
pub const LAYOUT_SECS: f32 = 0.32;

/// The angles of a block's slots (see the module docs). `Default` is the
/// uniform map.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AngleMap {
    /// `len + 1` slot edges from 0 to τ; `None` = uniform.
    edges: Option<Arc<[f32]>>,
    /// The runs of empty slots (first, last; ascending) of the compact
    /// layout: each hovers as one gap. `None` = every slot on its own.
    runs: Option<Arc<[(u32, u32)]>>,
}

impl AngleMap {
    /// The uniform map (every slot `τ/len`).
    pub fn uniform() -> AngleMap {
        AngleMap::default()
    }

    /// The compact map of a block whose slot `i` draws a cell when
    /// `occupied[i]` (see the module docs).
    pub fn compact(occupied: &[bool]) -> AngleMap {
        let n = occupied.len();
        let hosts = occupied.iter().filter(|&&o| o).count();
        if n < 2 || hosts == 0 {
            return AngleMap::uniform();
        }
        let mut runs: Vec<(u32, u32)> = Vec::new();
        let mut i = 0;
        while i < n {
            if occupied[i] {
                i += 1;
                continue;
            }
            let start = i;
            while i < n && !occupied[i] {
                i += 1;
            }
            runs.push((start as u32, (i - 1) as u32));
        }
        // Widths in uniform slots.
        let base = |l: f64| l.min(f64::from(RUN_MIN) + f64::from(RUN_SHARE) * l);
        let empty = (n - hosts) as f64;
        let sum_base: f64 = runs.iter().map(|&(s, e)| base(f64::from(e - s + 1))).sum();
        let unit = f64::from(TAU) / n as f64;
        let host_max = (f64::from(HOST_MAX) / unit).max(1.0);
        let mut host = (n as f64 - sum_base) / hosts as f64;
        // How far the runs blend back toward uniform (0 = compact).
        let mut blend = 0.0;
        if host > host_max {
            host = host_max;
            let room = empty - sum_base;
            if room > 1e-9 {
                blend = ((n as f64 - hosts as f64 * host - sum_base) / room).clamp(0.0, 1.0);
            }
        }
        let mut width = vec![host; n];
        for &(s, e) in &runs {
            let l = f64::from(e - s + 1);
            let b = base(l);
            let per = (b + blend * (l - b)) / l;
            for w in &mut width[s as usize..=e as usize] {
                *w = per;
            }
        }
        // Edges, scaled so the last one is exactly τ.
        let total: f64 = width.iter().sum();
        let k = f64::from(TAU) / total.max(1e-9);
        let mut edges = Vec::with_capacity(n + 1);
        let mut acc = 0.0f64;
        edges.push(0.0f32);
        for w in &width {
            acc += w * k;
            edges.push((acc as f32).min(TAU));
        }
        if let Some(last) = edges.last_mut() {
            *last = TAU;
        }
        AngleMap {
            edges: Some(edges.into()),
            runs: Some(runs.into()),
        }
    }

    /// Whether this is the uniform map.
    pub fn is_uniform(&self) -> bool {
        self.edges.is_none()
    }

    /// Whether the map fits a block of `len` slots (a table of another
    /// length is treated as uniform).
    pub fn fits(&self, len: u32) -> bool {
        self.edges
            .as_ref()
            .is_none_or(|e| e.len() == len as usize + 1)
    }

    /// Edge `i` (`0..=len`) of a block of `len` slots.
    fn edge(&self, len: u32, i: u32) -> f32 {
        match &self.edges {
            Some(e) => e.get(i as usize).copied().unwrap_or(TAU),
            None => i.min(len) as f32 * (TAU / len.max(1) as f32),
        }
    }

    /// Start and end angle of `slot`.
    pub fn span(&self, len: u32, slot: u32) -> (f32, f32) {
        (self.edge(len, slot), self.edge(len, slot + 1))
    }

    /// The slot at angle `a` (`0..τ`): one division, or a binary search
    /// over the edges.
    pub fn slot_at(&self, len: u32, a: f32) -> u32 {
        let a = a.rem_euclid(TAU);
        let last = len.max(1) - 1;
        match &self.edges {
            None => ((a / (TAU / len.max(1) as f32)) as u32).min(last),
            Some(e) => {
                // The first edge past `a`, minus one.
                let k = e.partition_point(|&x| x <= a);
                (k.saturating_sub(1) as u32).min(last)
            }
        }
    }

    /// The run of empty slots `slot` belongs to (compact only).
    pub fn run_of(&self, slot: u32) -> Option<(u32, u32)> {
        let runs = self.runs.as_ref()?;
        let k = runs.partition_point(|&(_, e)| e < slot);
        runs.get(k).copied().filter(|&(s, _)| s <= slot)
    }

    /// `from` blended toward `to` by `t` (0..1), slot edge by slot edge,
    /// for a block of `len` slots. The runs are `to`'s (what the pointer
    /// is about to see).
    pub fn lerp(from: &AngleMap, to: &AngleMap, len: u32, t: f32) -> AngleMap {
        let t = t.clamp(0.0, 1.0);
        if t >= 1.0 || from == to {
            return to.clone();
        }
        let edges: Vec<f32> = (0..=len)
            .map(|i| {
                let (a, b) = (from.edge(len, i), to.edge(len, i));
                a + (b - a) * t
            })
            .collect();
        AngleMap {
            edges: Some(edges.into()),
            runs: to.runs.clone(),
        }
    }

    /// The narrowest slot that is not in an empty run, radians.
    #[cfg(test)]
    pub fn min_host_angle(&self, len: u32) -> Option<f32> {
        (0..len)
            .filter(|&s| self.run_of(s).is_none())
            .map(|s| {
                let (a0, a1) = self.span(len, s);
                a1 - a0
            })
            .min_by(f32::total_cmp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A /24 like the demo: hosts scattered over the lower half, a long
    /// empty stretch, a few neighbours.
    fn demo_mask() -> Vec<bool> {
        let mut m = vec![false; 256];
        for i in [
            1, 7, 13, 14, 24, 29, 31, 32, 34, 44, 46, 51, 54, 63, 74, 81, 95, 100, 107, 118, 120,
            125, 131, 134, 136, 137, 142, 145, 150, 162, 170, 182, 186, 200, 207, 220, 231, 240,
        ] {
            m[i] = true;
        }
        m
    }

    fn check_monotonic(map: &AngleMap, len: u32) {
        assert_eq!(map.span(len, 0).0, 0.0);
        assert_eq!(map.span(len, len - 1).1, TAU, "covers the circle");
        let mut prev = 0.0;
        for s in 0..len {
            let (a0, a1) = map.span(len, s);
            assert!(a0 >= prev - 1e-6 && a1 > a0, "slot {s}: {a0}..{a1}");
            prev = a1;
        }
    }

    #[test]
    fn compact_is_monotonic_and_covers_the_circle() {
        let m = demo_mask();
        let map = AngleMap::compact(&m);
        assert!(!map.is_uniform() && map.fits(256) && !map.fits(64));
        check_monotonic(&map, 256);
        // Every host slot gets the same, generous angle: three uniform
        // slots or more, at most HOST_MAX.
        let unit = TAU / 256.0;
        let hosts: Vec<f32> = (0..256u32)
            .filter(|&s| m[s as usize])
            .map(|s| {
                let (a0, a1) = map.span(256, s);
                a1 - a0
            })
            .collect();
        let w = hosts[0];
        assert!(hosts.iter().all(|h| (h - w).abs() < 1e-4));
        assert!(w >= 3.0 * unit && w <= HOST_MAX + 1e-6, "{w}");
        assert!((map.min_host_angle(256).unwrap() - w).abs() < 1e-4);
        // Hosts take most of the circle.
        let share: f32 = hosts.iter().sum::<f32>() / TAU;
        assert!(share > 0.6, "{share}");
        // Runs: the gap between .1 and .7 (5 slots) is one run, narrower
        // than uniform but wider than the one-address gap .33.
        assert_eq!(map.run_of(3), Some((2, 6)));
        assert_eq!(map.run_of(33), Some((33, 33)));
        assert_eq!(map.run_of(7), None);
        let run_w = |s: u32, e: u32| map.span(256, e).1 - map.span(256, s).0;
        let five = run_w(2, 6);
        let one = run_w(33, 33);
        assert!((one - unit).abs() < 1e-4, "a lone gap keeps its slot");
        assert!(five < 5.0 * unit && five > one);
        // A long run stays clearly longer than a short one.
        let tail = map.run_of(250).unwrap();
        assert_eq!(tail, (241, 255));
        assert!(run_w(tail.0, tail.1) > 2.0 * one);
    }

    #[test]
    fn hit_test_round_trips() {
        for map in [AngleMap::uniform(), AngleMap::compact(&demo_mask())] {
            for s in 0..256u32 {
                let (a0, a1) = map.span(256, s);
                assert_eq!(map.slot_at(256, (a0 + a1) * 0.5), s);
                assert_eq!(map.slot_at(256, a0 + 1e-6), s, "start of {s}");
            }
            assert_eq!(map.slot_at(256, 0.0), 0);
            assert_eq!(map.slot_at(256, TAU), 0, "a full turn wraps");
            assert_eq!(map.slot_at(256, TAU - 1e-5), 255);
            assert_eq!(map.slot_at(256, -1e-3), 255);
        }
    }

    #[test]
    fn sparse_and_full_blocks() {
        // Three hosts: each capped at HOST_MAX, the runs blend back toward
        // uniform and still close the circle.
        let mut m = vec![false; 256];
        for i in [1, 100, 200] {
            m[i] = true;
        }
        let map = AngleMap::compact(&m);
        check_monotonic(&map, 256);
        let (a0, a1) = map.span(256, 100);
        assert!((a1 - a0 - HOST_MAX).abs() < 1e-4);
        // .100 stays near where it belongs (within a host's width).
        let uniform = 100.5 * TAU / 256.0;
        assert!(((a0 + a1) * 0.5 - uniform).abs() < HOST_MAX);
        // No host: uniform, every slot hovers on its own.
        let none = AngleMap::compact(&[false; 256]);
        assert!(none.is_uniform() && none.run_of(3).is_none());
        // Every address taken: uniform angles, no runs.
        let full = AngleMap::compact(&[true; 256]);
        check_monotonic(&full, 256);
        let (b0, b1) = full.span(256, 9);
        assert!((b1 - b0 - TAU / 256.0).abs() < 1e-5);
        // A /30's slots are wider than HOST_MAX already: uniform.
        let small = AngleMap::compact(&[false, true, false, false]);
        let (c0, c1) = small.span(4, 1);
        assert!((c1 - c0 - TAU / 4.0).abs() < 1e-4);
        // A one-slot block.
        assert!(AngleMap::compact(&[true]).is_uniform());
    }

    #[test]
    fn lerp_stays_monotonic_and_ends_on_target() {
        let c = AngleMap::compact(&demo_mask());
        let u = AngleMap::uniform();
        for t in [0.0, 0.1, 0.5, 0.9] {
            let m = AngleMap::lerp(&u, &c, 256, t);
            check_monotonic(&m, 256);
            assert_eq!(m.run_of(3), c.run_of(3), "the target's runs");
            let back = AngleMap::lerp(&c, &u, 256, t);
            check_monotonic(&back, 256);
        }
        assert_eq!(AngleMap::lerp(&u, &c, 256, 1.0), c);
        assert_eq!(AngleMap::lerp(&c, &u, 256, 1.0), u);
        let half = AngleMap::lerp(&u, &c, 256, 0.5);
        let (u0, _) = u.span(256, 100);
        let (c0, _) = c.span(256, 100);
        assert!((half.span(256, 100).0 - (u0 + c0) * 0.5).abs() < 1e-5);
        // A table of the wrong length does not fit.
        assert!(!c.fits(255) && u.fits(255));
    }
}
