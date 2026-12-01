//! Per-frame overlays on top of the cached mesh: hover and selection
//! highlights, the radar sweep while scanning, the "ping-in" pulse of a
//! newly found host, and the center disc.

use std::f32::consts::TAU;
use std::sync::Arc;

use eframe::egui::{self, Color32, FontId, Galley, Mesh, Pos2, Shape, Stroke, text::LayoutJob};

use crate::colors;
use crate::theme::{self, Pal};

use super::geometry::{Geometry, HOSTS, LATENCY, SERVICES, STATE};
use super::mesh::{DrawArc, Fill, outline_points, tessellate};

/// Radar revolutions per second (SPEC.md §4.2).
pub const RADAR_REV_PER_SEC: f32 = 0.8;
/// How long the radar fades out after the scan ends, seconds.
pub const RADAR_FADE_SECS: f32 = 0.3;
/// Length of the "ping-in" pulse of a newly found host, seconds.
pub const PULSE_SECS: f32 = 0.35;
/// Triangles in the radar fan.
const RADAR_SEGMENTS: usize = 32;
/// The angle the radar's tail spans behind its head.
const RADAR_TAIL: f32 = 1.15;

/// The highlight of one slot, or of a compact run of empty slots, over
/// the angles `(a0, a1)` (block scene): a faint column through every
/// band, a lighter main cell and an outline (accent and 2 pt when
/// selected, text and 1.25 pt on hover).
pub fn slot_highlight(
    geo: &Geometry,
    (a0, a1): (f32, f32),
    base: Option<Color32>,
    pal: &Pal,
    strong: bool,
) -> Vec<Shape> {
    // At least ~5 pt wide at the main band, so a thin slot still shows.
    let (s0, s1) = geo.band(STATE);
    let min = 5.0 / s0;
    let mid = (a0 + a1) * 0.5;
    let (h0, h1) = if a1 - a0 < min {
        (mid - min * 0.5, mid + min * 0.5)
    } else {
        (a0, a1)
    };
    let mut mesh = Mesh::default();
    let (c0, _) = geo.band(LATENCY);
    let (_, c1) = geo.band(SERVICES);
    tessellate(
        &mut mesh,
        geo.center,
        &DrawArc::solid(
            h0,
            h1,
            c0 - 2.0,
            c1 + 2.0,
            pal.text.gamma_multiply(if pal.dark { 0.10 } else { 0.07 }),
        ),
    );
    if let Some(c) = base {
        let lighter = colors::mix(c, Color32::WHITE, if pal.dark { 0.22 } else { 0.3 });
        tessellate(
            &mut mesh,
            geo.center,
            &DrawArc {
                fill: Fill::Solid,
                gap: 0.6,
                ..DrawArc::solid(a0, a1, s0, s1, lighter)
            },
        );
    }
    let (color, width) = if strong {
        (pal.accent, 2.0)
    } else {
        (pal.text, 1.25)
    };
    let pts = outline_points(geo.center, h0, h1, s0 - 1.5, s1 + 1.5);
    vec![
        Shape::mesh(mesh),
        Shape::closed_line(pts, Stroke::new(width, color)),
    ]
}

/// The highlight of a host sliver in the overview: a wider, lighter
/// sliver with an outline.
pub fn sliver_highlight(
    geo: &Geometry,
    addr: u32,
    base: Color32,
    pal: &Pal,
    strong: bool,
) -> Vec<Shape> {
    let Some(slot) = geo.slot_of(std::net::Ipv4Addr::from(addr)) else {
        return Vec::new();
    };
    let (a0, a1) = geo.slot_span(slot);
    let (h0, h1) = geo.band(HOSTS);
    let arc = DrawArc::solid(a0, a1, h0, h1, colors::mix(base, Color32::WHITE, 0.2)).widened(4.0);
    let mut mesh = Mesh::default();
    tessellate(&mut mesh, geo.center, &arc);
    let (color, width) = if strong {
        (pal.accent, 2.0)
    } else {
        (pal.text, 1.25)
    };
    let pts = outline_points(geo.center, arc.a0, arc.a1, h0 - 2.0, h1 + 2.0);
    vec![
        Shape::mesh(mesh),
        Shape::closed_line(pts, Stroke::new(width, color)),
    ]
}

/// The outline of a hovered block in the overview.
pub fn block_highlight(geo: &Geometry, span: (f32, f32), pal: &Pal) -> Vec<Shape> {
    let (b0, b1) = geo.band(super::geometry::BLOCKS);
    let mut mesh = Mesh::default();
    tessellate(
        &mut mesh,
        geo.center,
        &DrawArc {
            gap: 2.0,
            ..DrawArc::solid(span.0, span.1, b0, b1, pal.text.gamma_multiply(0.08))
        },
    );
    let ga = (1.0 / b0).min((span.1 - span.0) * 0.25);
    let pts = outline_points(geo.center, span.0 + ga, span.1 - ga, b0 + 1.0, b1 - 1.0);
    vec![
        Shape::mesh(mesh),
        Shape::closed_line(pts, Stroke::new(1.25, pal.text)),
    ]
}

/// The radar fan: a wedge from `r0` to `r1` whose head is at angle
/// `head`, fading out over its tail; `alpha` scales it (the fade on Done).
pub fn radar(geo: &Geometry, head: f32, (r0, r1): (f32, f32), alpha: f32, pal: &Pal) -> Vec<Shape> {
    if alpha <= 0.0 {
        return Vec::new();
    }
    let peak = if pal.dark { 0.20 } else { 0.16 } * alpha;
    let mut mesh = Mesh::default();
    for k in 0..=RADAR_SEGMENTS {
        let t = k as f32 / RADAR_SEGMENTS as f32;
        let a = head - t * RADAR_TAIL;
        let c = pal.accent.gamma_multiply(peak * (1.0 - t).powf(1.7));
        mesh.colored_vertex(geo.point(r0, a), c);
        mesh.colored_vertex(geo.point(r1, a), c);
    }
    for k in 0..RADAR_SEGMENTS as u32 {
        let i = 2 * k;
        mesh.add_triangle(i, i + 1, i + 2);
        mesh.add_triangle(i + 1, i + 3, i + 2);
    }
    let edge = Shape::line_segment(
        [geo.point(r0, head), geo.point(r1, head)],
        Stroke::new(1.5, pal.accent.gamma_multiply(0.6 * alpha)),
    );
    vec![Shape::mesh(mesh), edge]
}

/// The radar's head angle at time `t` since it started.
pub fn radar_head(t: f64) -> f32 {
    ((t * f64::from(RADAR_REV_PER_SEC)).fract() as f32) * TAU
}

/// The "ping-in" pulse of a host found `age` seconds ago: a glow around
/// its cell that grows and fades over [`PULSE_SECS`].
pub fn pulse(
    geo: &Geometry,
    span: (f32, f32),
    radii: (f32, f32),
    color: Color32,
    age: f32,
) -> Option<Shape> {
    let e = age / PULSE_SECS;
    if !(0.0..1.0).contains(&e) {
        return None;
    }
    let grow = 2.0 + 7.0 * e;
    let fade = (1.0 - e).powi(2);
    let (r0, r1) = radii;
    let mid = (span.0 + span.1) * 0.5;
    let half = ((span.1 - span.0) * 0.5).max(1.0 / r1) + grow / r1;
    let mut mesh = Mesh::default();
    tessellate(
        &mut mesh,
        geo.center,
        &DrawArc::solid(
            mid - half,
            mid + half,
            (r0 - grow).max(0.0),
            r1 + grow,
            color.gamma_multiply(0.45 * fade),
        ),
    );
    Some(Shape::mesh(mesh))
}

/// What the center disc says.
pub struct CenterText {
    /// The range or block ("192.168.77.0/24").
    pub title: String,
    /// The big number.
    pub big: String,
    /// Under it ("online", "Scanning… 62%").
    pub word: String,
    /// The word's color (the accent while scanning).
    pub word_color: Color32,
    /// The small line: new / offline counts, or the elapsed time.
    pub sub: Vec<(String, Color32)>,
    /// The "back to the overview" hint (zoomed into a block).
    pub up_hint: Option<String>,
    /// Scan progress 0..1 while scanning (a ring along the disc's edge).
    pub progress: Option<f32>,
}

/// Paints the center disc (RingScan's `paint_center` with a progress ring
/// and colored parts in the small line). `alpha` fades the text during a
/// zoom.
pub fn center_disc(
    painter: &egui::Painter,
    geo: &Geometry,
    pal: &Pal,
    text: &CenterText,
    hovered: bool,
    alpha: f32,
) {
    let r = super::geometry::DISC * geo.radius - 1.0;
    let c = geo.center;
    let fill = if hovered && text.up_hint.is_some() {
        pal.disc_hover
    } else {
        pal.disc
    };
    painter.circle_filled(
        c + egui::vec2(0.0, 1.5),
        r + 0.5,
        pal.shadow.gamma_multiply(0.55),
    );
    painter.circle(c, r, fill, Stroke::new(1.0, pal.border));
    if let Some(p) = text.progress {
        let rr = r - 4.0;
        painter.circle_stroke(c, rr, Stroke::new(2.5, pal.bar_track));
        let span = p.clamp(0.0, 1.0) * TAU;
        if span > 0.01 {
            let n = ((span * rr) / 3.0).ceil().max(2.0) as usize;
            let pts: Vec<Pos2> = (0..=n)
                .map(|k| geo.point(rr, span * k as f32 / n as f32))
                .collect();
            painter.add(Shape::line(pts, Stroke::new(2.5, pal.accent)));
        }
    }
    if alpha <= 0.01 {
        return;
    }
    let max_w = r * 1.62;
    let fit = |job: LayoutJob| -> Arc<Galley> {
        let g = painter.layout_job(job.clone());
        if g.size().x <= max_w {
            return g;
        }
        // Too wide: shrink the fonts proportionally (numbers and ranges
        // read better smaller than cut).
        let k = (max_w / g.size().x).max(0.5);
        let mut j = job;
        for s in &mut j.sections {
            s.format.font_id.size *= k;
        }
        painter.layout_job(j)
    };
    let simple = |t: &str, font: FontId, color: Color32| {
        LayoutJob::simple_singleline(t.to_string(), font, color.gamma_multiply(alpha))
    };
    let big = (r * 0.40).clamp(20.0, 46.0);
    let title = (r * 0.15).clamp(11.0, 13.5);
    let word = (r * 0.155).clamp(11.0, 14.0);
    let small = (r * 0.135).clamp(10.0, 12.5);
    // A small disc keeps only the number and its word.
    let roomy = r >= 55.0;
    let mut galleys: Vec<(Arc<Galley>, f32)> = Vec::new();
    if roomy {
        let g = simple(&text.title, FontId::proportional(title), pal.text_dim);
        galleys.push((fit(g), 0.0));
    }
    galleys.push((fit(simple(&text.big, theme::semibold(big), pal.text)), -2.0));
    let g = simple(&text.word, FontId::proportional(word), text.word_color);
    galleys.push((fit(g), 0.0));
    if roomy && !text.sub.is_empty() {
        let mut job = LayoutJob::default();
        for (k, (t, color)) in text.sub.iter().enumerate() {
            if k > 0 {
                job.append(
                    " · ",
                    0.0,
                    egui::TextFormat::simple(
                        FontId::proportional(small),
                        pal.text_faint.gamma_multiply(alpha),
                    ),
                );
            }
            job.append(
                t,
                0.0,
                egui::TextFormat::simple(FontId::proportional(small), color.gamma_multiply(alpha)),
            );
        }
        galleys.push((fit(job), 3.0));
    }
    let total: f32 = galleys.iter().map(|(g, extra)| g.size().y + extra).sum();
    // Leave the top to the "overview" hint.
    let shift = if text.up_hint.is_some() {
        r * 0.08
    } else {
        0.0
    };
    let mut y = c.y - total * 0.5 + shift;
    for (g, extra) in galleys {
        y += extra.max(0.0);
        let pos = Pos2::new(c.x - g.size().x * 0.5, y);
        y += g.size().y + extra.min(0.0);
        painter.galley(pos, g, Color32::PLACEHOLDER);
    }
    if let Some(hint) = text.up_hint.as_ref().filter(|_| roomy) {
        let color = if hovered { pal.accent } else { pal.text_faint };
        let mut job = LayoutJob::default();
        job.append(
            theme::icon::SORT_UP,
            0.0,
            egui::TextFormat::simple(theme::icon_font(9.0), color.gamma_multiply(alpha)),
        );
        job.append(
            hint,
            4.0,
            egui::TextFormat::simple(FontId::proportional(small), color.gamma_multiply(alpha)),
        );
        let g = fit(job);
        let pos = Pos2::new(c.x - g.size().x * 0.5, c.y - r + r * 0.17);
        painter.galley(pos, g, Color32::PLACEHOLDER);
    } else if text.up_hint.is_some() {
        // A small disc (a small window, where the toolbar has no room for
        // the breadcrumb either) keeps the arrow: a click here zooms out.
        let color = if hovered { pal.accent } else { pal.text_faint };
        painter.text(
            Pos2::new(c.x, c.y - r + (r * 0.16).max(5.0)),
            egui::Align2::CENTER_CENTER,
            theme::icon::SORT_UP,
            theme::icon_font(9.0),
            color.gamma_multiply(alpha),
        );
    }
}
