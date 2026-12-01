//! Tessellation: annular sectors into one triangle mesh, RingScan's
//! `chart.rs` machinery (`DrawArc`, `Fill`, `tessellate`, `strip`,
//! `outline_points`, `build_mesh`, `ease`, the zoom map).
//!
//! Every arc is a triangle strip whose segment count follows its outer arc
//! length (≈4 pt per segment), so a slot of a /24 costs two triangles and a
//! full track ring a few hundred. Arcs are inset by half their `gap` on
//! every side, which leaves a hairline of background between neighbours;
//! the inset never takes more than a quarter of an arc, so slivers do not
//! vanish. Edges are smoothed by the window's 4× MSAA instead of egui's
//! feathering (which only applies to paths). The mesh of a frame at rest is
//! cached by the caller.
//!
//! # Zoom map
//!
//! Zooming from the overview into block `A` (span `A0..A1`) draws an
//! overview angle `a` at `lerp(a, Z(a), p)` with `Z(a) = clamp((a −
//! A0)/(A1 − A0)·τ, 0, τ)` and `p = ease(t / ZOOM_SECS)`: the block opens
//! to the full circle while its neighbours shrink to nothing at its edges.
//! The block scene's own angles are mapped back into overview angles
//! (`A0 + a/τ·(A1 − A0)`) and drawn with the same map, so at `p = 0` they
//! sit exactly inside block A and at `p = 1` they are the block scene.

use std::f32::consts::TAU;

use eframe::egui::{Color32, Mesh, Pos2, Shape, Stroke};

/// Target length of one tessellation segment, in points.
const SEG_LEN: f32 = 4.0;
/// Duration of the zoom animation, seconds.
pub const ZOOM_SECS: f32 = 0.22;

/// How an arc is filled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fill {
    Solid,
    /// Two-tone stripes across the arc (rings about 3.5 pt apart along the
    /// radius), so they show even on a slot a few points wide: an
    /// unconfirmed host.
    Stripes(Color32),
    /// A faint fill plus an outline of this color: an offline known device.
    Outlined(Color32),
}

/// One arc ready to tessellate (screen radii, angles in radians).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DrawArc {
    pub a0: f32,
    pub a1: f32,
    pub r0: f32,
    pub r1: f32,
    pub color: Color32,
    pub fill: Fill,
    /// Hairline left between neighbours, points.
    pub gap: f32,
}

impl DrawArc {
    /// A solid arc without a gap.
    pub fn solid(a0: f32, a1: f32, r0: f32, r1: f32, color: Color32) -> DrawArc {
        DrawArc {
            a0,
            a1,
            r0,
            r1,
            color,
            fill: Fill::Solid,
            gap: 0.0,
        }
    }

    /// The arc with every color multiplied by `alpha` (fades).
    pub fn faded(mut self, alpha: f32) -> DrawArc {
        if alpha < 1.0 {
            let k = alpha.clamp(0.0, 1.0);
            self.color = self.color.gamma_multiply(k);
            self.fill = match self.fill {
                Fill::Solid => Fill::Solid,
                Fill::Stripes(c) => Fill::Stripes(c.gamma_multiply(k)),
                Fill::Outlined(c) => Fill::Outlined(c.gamma_multiply(k)),
            };
        }
        self
    }

    /// Widens the arc around its middle to at least `px` points at its
    /// outer radius (a host sliver of a large range stays visible).
    pub fn widened(mut self, px: f32) -> DrawArc {
        let min = px / self.r1.max(1.0);
        if self.a1 - self.a0 < min {
            let mid = (self.a0 + self.a1) * 0.5;
            self.a0 = mid - min * 0.5;
            self.a1 = mid + min * 0.5;
        }
        self
    }
}

/// Appends an annular sector to `mesh`.
pub fn tessellate(mesh: &mut Mesh, center: Pos2, a: &DrawArc) {
    let span = a.a1 - a.a0;
    let thick = a.r1 - a.r0;
    if span <= 0.0 || thick <= 0.05 || a.color.a() == 0 && !matches!(a.fill, Fill::Stripes(_)) {
        return;
    }
    let gap = a.gap;
    // Radial inset, at most a quarter of the thickness on each side.
    let rg = (gap * 0.5).min(thick * 0.25);
    let (ri, ro) = (a.r0 + rg, a.r1 - rg);
    // Angular inset as a constant pixel width: different angles at the
    // inner and outer edge, at most a quarter of the span.
    let gi = (gap * 0.5 / ri.max(1.0)).min(span * 0.25);
    let go = (gap * 0.5 / ro.max(1.0)).min(span * 0.25);
    let (i0, i1) = (a.a0 + gi, a.a1 - gi);
    let (o0, o1) = (a.a0 + go, a.a1 - go);
    let n = ((span * ro) / SEG_LEN).ceil().clamp(1.0, 720.0) as usize;
    match a.fill {
        Fill::Stripes(other) => {
            // Rings ~3.5 pt apart along the radius, each its own strip.
            let stripes = ((ro - ri) / 3.5).round().clamp(1.0, 64.0) as usize;
            for s in 0..stripes {
                let t0 = s as f32 / stripes as f32;
                let t1 = (s + 1) as f32 / stripes as f32;
                let color = if s.is_multiple_of(2) { a.color } else { other };
                if color.a() == 0 {
                    continue;
                }
                let (r0, r1) = (ri + (ro - ri) * t0, ri + (ro - ri) * t1);
                // The angular inset follows the radius.
                let lerp = |x: f32, y: f32, t: f32| x + (y - x) * t;
                strip(
                    mesh,
                    center,
                    (r0, lerp(i0, o0, t0), lerp(i1, o1, t0)),
                    (r1, lerp(i0, o0, t1), lerp(i1, o1, t1)),
                    n,
                    color,
                );
            }
        }
        Fill::Solid | Fill::Outlined(_) => {
            strip(mesh, center, (ri, i0, i1), (ro, o0, o1), n, a.color);
        }
    }
}

/// Triangle strip between an inner and an outer arc.
fn strip(
    mesh: &mut Mesh,
    center: Pos2,
    inner: (f32, f32, f32),
    outer: (f32, f32, f32),
    n: usize,
    color: Color32,
) {
    let base = mesh.vertices.len() as u32;
    mesh.reserve_vertices(2 * (n + 1));
    mesh.reserve_triangles(2 * n);
    // Walk both edges by rotating a unit vector instead of calling sin_cos
    // per vertex; the rounding error over 720 steps stays far below a pixel.
    let (mut si, mut ci) = inner.1.sin_cos();
    let (sdi, cdi) = ((inner.2 - inner.1) / n as f32).sin_cos();
    let (mut so, mut co) = outer.1.sin_cos();
    let (sdo, cdo) = ((outer.2 - outer.1) / n as f32).sin_cos();
    for _ in 0..=n {
        mesh.colored_vertex(
            Pos2::new(center.x + inner.0 * si, center.y - inner.0 * ci),
            color,
        );
        mesh.colored_vertex(
            Pos2::new(center.x + outer.0 * so, center.y - outer.0 * co),
            color,
        );
        (si, ci) = (si * cdi + ci * sdi, ci * cdi - si * sdi);
        (so, co) = (so * cdo + co * sdo, co * cdo - so * sdo);
    }
    for k in 0..n as u32 {
        let i = base + 2 * k;
        mesh.add_triangle(i, i + 1, i + 2);
        mesh.add_triangle(i + 1, i + 3, i + 2);
    }
}

/// Outline of an annular sector as a closed polyline.
pub fn outline_points(center: Pos2, a0: f32, a1: f32, r0: f32, r1: f32) -> Vec<Pos2> {
    let span = (a1 - a0).max(0.0);
    let n = ((span * r1) / SEG_LEN).ceil().clamp(1.0, 720.0) as usize;
    let pt = |r: f32, ang: f32| {
        let (s, c) = ang.sin_cos();
        Pos2::new(center.x + r * s, center.y - r * c)
    };
    let mut pts = Vec::with_capacity(2 * n + 2);
    for k in 0..=n {
        pts.push(pt(r1, a0 + span * k as f32 / n as f32));
    }
    for k in (0..=n).rev() {
        pts.push(pt(r0, a0 + span * k as f32 / n as f32));
    }
    pts
}

/// Builds the mesh of `arcs` plus the outline shapes of outlined arcs.
pub fn build_mesh(arcs: &[DrawArc], center: Pos2) -> (Mesh, Vec<Shape>) {
    let mut mesh = Mesh::default();
    let mut extra = Vec::new();
    for a in arcs {
        tessellate(&mut mesh, center, a);
        if let Fill::Outlined(stroke) = a.fill
            && stroke.a() > 0
            && a.r1 - a.r0 > 2.0
        {
            // Inside the gap, so neighbours keep their hairline.
            let rg = a.gap * 0.5 + 0.5;
            let span = a.a1 - a.a0;
            let ga = ((a.gap * 0.5 + 0.5) / a.r0.max(1.0)).min(span * 0.3);
            let pts = outline_points(center, a.a0 + ga, a.a1 - ga, a.r0 + rg, a.r1 - rg);
            extra.push(Shape::closed_line(pts, Stroke::new(1.0, stroke)));
        }
    }
    (mesh, extra)
}

/// easeInOutCubic
pub fn ease(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    if t < 0.5 {
        4.0 * t * t * t
    } else {
        1.0 - (-2.0 * t + 2.0).powi(3) / 2.0
    }
}

/// The zoom map between the overview and one of its blocks at progress
/// `p` (0 = overview, 1 = block; see the module docs).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ZoomMap {
    pub p: f32,
    /// The block's span in the overview.
    pub a0: f32,
    pub a1: f32,
}

impl ZoomMap {
    fn width(&self) -> f32 {
        (self.a1 - self.a0).max(1e-6)
    }

    /// Screen angle of overview angle `a`.
    pub fn outer(&self, a: f32) -> f32 {
        let z = ((a - self.a0) / self.width() * TAU).clamp(0.0, TAU);
        a + (z - a) * self.p
    }

    /// Screen angle of block-scene angle `a`.
    pub fn inner(&self, a: f32) -> f32 {
        self.outer(self.a0 + a / TAU * self.width())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arc() -> DrawArc {
        DrawArc::solid(0.0, 1.0, 50.0, 80.0, Color32::RED)
    }

    #[test]
    fn tessellation_counts_and_insets() {
        let mut mesh = Mesh::default();
        tessellate(&mut mesh, Pos2::ZERO, &arc());
        // Segment count follows the outer arc length (80 pt / 4 pt).
        assert_eq!(mesh.vertices.len(), 2 * (20 + 1));
        assert_eq!(mesh.indices.len(), 3 * 2 * 20);
        assert!(mesh.is_valid());
        // Empty spans and transparent arcs add nothing.
        let n = mesh.vertices.len();
        tessellate(&mut mesh, Pos2::ZERO, &DrawArc { a1: 0.0, ..arc() });
        tessellate(
            &mut mesh,
            Pos2::ZERO,
            &DrawArc {
                color: Color32::TRANSPARENT,
                ..arc()
            },
        );
        assert_eq!(mesh.vertices.len(), n);
        // With a gap every vertex stays inside the inset sector.
        let mut m = Mesh::default();
        let a = DrawArc { gap: 2.0, ..arc() };
        tessellate(&mut m, Pos2::ZERO, &a);
        for v in &m.vertices {
            let r = v.pos.to_vec2().length();
            assert!((50.9..=79.1).contains(&r), "r {r}");
            let ang = v.pos.x.atan2(-v.pos.y);
            assert!(ang > 0.0 && ang < 1.0);
        }
        // A sliver keeps three quarters of its span.
        let mut m = Mesh::default();
        let thin = DrawArc {
            a1: 0.001,
            gap: 2.0,
            ..arc()
        };
        tessellate(&mut m, Pos2::ZERO, &thin);
        assert_eq!(m.vertices.len(), 4);
    }

    #[test]
    fn stripes_alternate_along_the_radius() {
        let mut m = Mesh::default();
        let a = DrawArc {
            fill: Fill::Stripes(Color32::BLUE),
            ..arc()
        };
        tessellate(&mut m, Pos2::ZERO, &a);
        // 30 pt of ring in ~3.5 pt stripes: 9 strips of 21 vertex pairs.
        assert_eq!(m.vertices.len(), 9 * 2 * 21);
        assert!(m.vertices.iter().any(|v| v.color == Color32::BLUE));
        assert!(m.vertices.iter().any(|v| v.color == Color32::RED));
        // A transparent second color leaves gaps instead.
        let mut m = Mesh::default();
        let a = DrawArc {
            fill: Fill::Stripes(Color32::TRANSPARENT),
            ..arc()
        };
        tessellate(&mut m, Pos2::ZERO, &a);
        assert_eq!(m.vertices.len(), 5 * 2 * 21);
    }

    #[test]
    fn outlines_widening_and_fades() {
        let a = DrawArc {
            fill: Fill::Outlined(Color32::GRAY),
            ..arc()
        };
        let (mesh, extra) = build_mesh(&[a, arc()], Pos2::ZERO);
        assert_eq!(extra.len(), 1);
        assert!(mesh.is_valid());
        let w = DrawArc {
            a1: 0.0001,
            ..arc()
        }
        .widened(2.0);
        assert!(((w.a1 - w.a0) * w.r1 - 2.0).abs() < 1e-3);
        assert!((w.a0 + w.a1) * 0.5 - 0.00005 < 1e-6);
        let f = a.faded(0.5);
        assert!(f.color.r() < a.color.r());
        assert!(matches!(f.fill, Fill::Outlined(c) if c.a() < 255));
    }

    #[test]
    fn zoom_map_opens_the_block() {
        let (a0, a1) = (TAU / 4.0, TAU / 2.0);
        let at = |p| ZoomMap { p, a0, a1 };
        // p = 0: the identity; inner angles sit inside the block.
        assert!((at(0.0).outer(1.0) - 1.0).abs() < 1e-6);
        assert!((at(0.0).inner(0.0) - a0).abs() < 1e-6);
        assert!((at(0.0).inner(TAU) - a1).abs() < 1e-5);
        // p = 1: the block is the full circle, the rest collapses to its
        // edges.
        assert!((at(1.0).outer(a0)).abs() < 1e-6);
        assert!((at(1.0).outer(a1) - TAU).abs() < 1e-5);
        assert!((at(1.0).inner(1.0) - 1.0).abs() < 1e-5);
        assert_eq!(at(1.0).outer(0.1), 0.0);
        assert!((at(1.0).outer(5.0) - TAU).abs() < 1e-6);
        // Monotonic at every p: no arc turns inside out.
        for p in [0.0, 0.3, 0.5, 0.8, 1.0] {
            let m = at(ease(p));
            let mut prev = -1.0;
            for k in 0..=100 {
                let a = TAU * k as f32 / 100.0;
                let s = m.outer(a);
                assert!(s >= prev - 1e-5, "p {p} a {a}");
                prev = s;
            }
        }
        assert_eq!(ease(0.0), 0.0);
        assert_eq!(ease(1.0), 1.0);
        assert!((ease(0.5) - 0.5).abs() < 1e-6);
    }
}
