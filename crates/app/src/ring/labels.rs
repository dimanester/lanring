//! Text on the ring: the hosts' radial name labels, the overview's block
//! labels and the quarter labels.
//!
//! **Names** (SPEC.md §4.2) start just outside the service rings and run
//! outward along the host's radius, upright on the left half (there they
//! read toward the center, ending at the same radius). They may run past R
//! to the edge of the ring's rect, so diagonals get longer names than the
//! sides; a name that does not fit is shortened with "…", and one that
//! cannot keep four characters falls back to its last octet (".23").
//! Placement is greedy by priority (selected, hovered, gateway, this PC,
//! new, custom name, any name, then the bare octets, lower addresses
//! first) with a minimum angular separation of (line height + 2) / r, so
//! labels never overlap; the rest is in the tooltip. No names below an R
//! of [`LABELS_MIN_R`](super::geometry::LABELS_MIN_R).
//!
//! **Block labels** ("10.0.3.0/24" over "12 online") are tangential and
//! drawn only where both lines fit inside their block's arc, checked with
//! RingScan's `rect_fits` (corners against both circles and the straight
//! sides of the sector).

use std::f32::consts::{PI, TAU};
use std::sync::Arc;

use eframe::egui::{
    self, Color32, FontId, Galley, Pos2, Shape, epaint::TextShape, text::LayoutJob, vec2,
};
use lanring_core::host::HostState;

use crate::i18n::Tr;
use crate::model::{NetView, Row};
use crate::theme::{self, Pal};

use super::geometry::{BLOCKS, Geometry, LABELS_MIN_R, NAMES, QUARTER};
use super::overview::BlockStats;
use super::scene::{Look, rows_in};

/// One placed label: the galley's top-left corner, the galley and its
/// rotation around that corner.
#[derive(Clone, Debug)]
pub struct Label {
    pub pos: Pos2,
    pub galley: Arc<Galley>,
    pub angle: f32,
}

impl Label {
    /// A label whose text is centered on `c`, rotated by `rot`.
    fn centered(galley: Arc<Galley>, c: Pos2, rot: f32) -> Label {
        let (s, co) = rot.sin_cos();
        let (hw, hh) = (galley.size().x * 0.5, galley.size().y * 0.5);
        let pos = Pos2::new(c.x - hw * co + hh * s, c.y - hw * s - hh * co);
        Label {
            pos,
            galley,
            angle: rot,
        }
    }

    /// The four corners of the rotated text box (tests).
    #[cfg(test)]
    pub fn corners(&self) -> [Pos2; 4] {
        let (s, c) = self.angle.sin_cos();
        let (w, h) = (self.galley.size().x, self.galley.size().y);
        let x = vec2(c, s);
        let y = vec2(-s, c);
        [
            self.pos,
            self.pos + x * w,
            self.pos + x * w + y * h,
            self.pos + y * h,
        ]
    }
}

/// The shapes of `labels` at opacity `alpha`.
pub fn label_shapes(labels: &[Label], alpha: f32) -> Vec<Shape> {
    labels
        .iter()
        .map(|l| {
            Shape::Text(
                TextShape::new(l.pos, l.galley.clone(), Color32::PLACEHOLDER)
                    .with_angle(l.angle)
                    .with_opacity_factor(alpha),
            )
        })
        .collect()
}

/// Font size of the name labels.
pub const NAME_SIZE: f32 = 11.5;
/// Where a name starts, past the "new" dot.
pub fn name_radius(geo: &Geometry) -> f32 {
    NAMES * geo.radius + 8.0
}
/// Longest a name label gets, points.
const NAME_MAX_W: f32 = 170.0;

/// The label priority of a row (lower first).
fn priority(r: &Row, selected: Option<u32>, hovered: Option<u32>) -> u8 {
    let ip = u32::from(r.ip());
    if Some(ip) == selected {
        0
    } else if Some(ip) == hovered {
        1
    } else if r.host.is_gateway {
        2
    } else if r.host.is_self {
        3
    } else if r.new {
        4
    } else if r.custom.is_some() {
        5
    } else if r.name.is_some() {
        6
    } else {
        7
    }
}

/// The last octet as a label (".23").
pub fn octet(ip: std::net::Ipv4Addr) -> String {
    format!(".{}", ip.octets()[3])
}

/// Lays out `text` (with an optional leading glyph) shortened with "…"
/// to at most `max_w` points; `None` when fewer than `min_chars`
/// characters would be left.
fn fit_text(
    painter: &egui::Painter,
    glyph: Option<&str>,
    text: &str,
    font: &FontId,
    color: Color32,
    max_w: f32,
    min_chars: usize,
) -> Option<Arc<Galley>> {
    let job = |t: &str| {
        let mut job = LayoutJob::default();
        if let Some(g) = glyph {
            job.append(
                g,
                0.0,
                egui::TextFormat::simple(theme::icon_font(font.size - 0.5), color),
            );
            job.append(t, 4.0, egui::TextFormat::simple(font.clone(), color));
        } else {
            job.append(t, 0.0, egui::TextFormat::simple(font.clone(), color));
        }
        painter.layout_job(job)
    };
    let full = job(text);
    if full.size().x <= max_w {
        return Some(full);
    }
    let chars: Vec<char> = text.chars().collect();
    // Estimate from the average width, then step down until it fits.
    let per = full.size().x / chars.len().max(1) as f32;
    let mut n = ((max_w / per.max(1.0)) as usize).min(chars.len().saturating_sub(1));
    while n >= min_chars {
        let mut s: String = chars[..n].iter().collect::<String>().trim_end().to_string();
        s.push('…');
        let g = job(&s);
        if g.size().x <= max_w {
            return Some(g);
        }
        n -= 1;
    }
    None
}

/// The radial name labels of one block (see the module docs).
pub fn name_labels(
    painter: &egui::Painter,
    view: &NetView,
    geo: &Geometry,
    look: &Look<'_>,
    (selected, hovered): (Option<u32>, Option<u32>),
) -> Vec<Label> {
    if geo.radius < LABELS_MIN_R || geo.overview() {
        return Vec::new();
    }
    let pal = look.pal;
    let r0 = name_radius(geo);
    let mut cands: Vec<(u8, usize)> = rows_in(view, geo.first, geo.len)
        .filter(|&i| {
            let r = &view.rows()[i];
            r.host.state != HostState::NoResponse && look.shown(i)
        })
        .map(|i| (priority(&view.rows()[i], selected, hovered), i))
        .collect();
    cands.sort_unstable();
    let line_h = NAME_SIZE * 1.3;
    let sep = (line_h + 2.0) / r0;
    let mut taken: Vec<f32> = Vec::new();
    let mut out = Vec::new();
    for (prio, i) in cands {
        let r = &view.rows()[i];
        let Some(slot) = geo.slot_of(r.ip()) else {
            continue;
        };
        let (a0, a1) = geo.slot_span(slot);
        let a = (a0 + a1) * 0.5;
        if taken.iter().any(|&t| {
            let d = (t - a).rem_euclid(TAU);
            d.min(TAU - d) < sep
        }) {
            continue;
        }
        let strong = prio <= 1;
        let font = if prio == 0 {
            theme::semibold(NAME_SIZE)
        } else {
            FontId::proportional(NAME_SIZE)
        };
        let color = if strong {
            pal.text
        } else if r.host.state == HostState::OfflineKnown || r.host.state == HostState::Unconfirmed
        {
            pal.text_faint
        } else {
            pal.text_dim
        };
        let glyph = if r.host.is_self || r.host.is_gateway {
            Some(theme::device::glyph(if r.host.is_gateway {
                lanring_core::host::DeviceKind::Router
            } else {
                lanring_core::host::DeviceKind::Computer
            }))
        } else {
            None
        };
        let room = geo.label_room(r0, a, line_h * 0.5).min(NAME_MAX_W);
        let name = r.name.as_deref().filter(|n| !n.is_empty());
        let galley = name
            .and_then(|n| fit_text(painter, glyph, n, &font, color, room, 4))
            .or_else(|| fit_text(painter, glyph, &octet(r.ip()), &font, color, room, 99));
        let Some(galley) = galley else {
            continue;
        };
        taken.push(a);
        out.push(radial(geo, galley, r0, a));
    }
    out
}

/// A radial label starting at radius `r0` on angle `a`: outward on the
/// right half, ending at `r0` (reading inward, upright) on the left.
fn radial(geo: &Geometry, galley: Arc<Galley>, r0: f32, a: f32) -> Label {
    let w = galley.size().x;
    let left = a.rem_euclid(TAU) >= PI;
    let rot = if left { a + PI / 2.0 } else { a - PI / 2.0 };
    let c = geo.point(r0 + w * 0.5, a);
    Label::centered(galley, c, rot)
}

/// The upright tangential rotation at angle `a` (text along the circle,
/// flipped on the lower half).
fn tangential(a: f32) -> f32 {
    let a = a.rem_euclid(TAU);
    if a > TAU * 0.25 && a < TAU * 0.75 {
        a - PI
    } else {
        a
    }
}

/// Quarter labels are drawn only at this R or more.
pub const QUARTER_MIN_R: f32 = 160.0;

/// The quarter labels of a block (".0 .64 .128 .192", the last octets of
/// the addresses a quarter of the block apart) or of an overview whose
/// block labels do not fit (".0.0 .64.0 …", the last two octets). Each
/// sits where its address starts on the angle map: at 12, 3, 6 and 9
/// o'clock in the uniform layout, wherever the hosts before it push it in
/// the compact one (a label that would touch one already placed is left
/// out).
pub fn quarter_labels(painter: &egui::Painter, geo: &Geometry, pal: &Pal) -> Vec<Label> {
    // A small ring has no room between the disc and the latency band.
    if geo.radius < QUARTER_MIN_R {
        return Vec::new();
    }
    let font = FontId::proportional(10.0);
    let r = QUARTER * geo.radius;
    let mut placed: Vec<(f32, f32)> = Vec::new();
    let mut out = Vec::new();
    for q in 0..4u32 {
        let slot = (u64::from(geo.len) * u64::from(q) / 4) as u32;
        let o = geo.addr(slot).octets();
        let text = if geo.overview() {
            format!(".{}.{}", o[2], o[3])
        } else {
            format!(".{}", o[3])
        };
        let a = geo.slot_span(slot).0;
        let g = painter.layout_no_wrap(text, font.clone(), pal.text_faint);
        let half = g.size().x * 0.5 + 3.0;
        let close = placed.iter().any(|&(b, hb)| {
            let d = (a - b).rem_euclid(TAU);
            d.min(TAU - d) * r < half + hb
        });
        if close {
            continue;
        }
        placed.push((a, half));
        out.push(Label::centered(g, geo.point(r, a), tangential(a)));
    }
    out
}

/// Is the rectangle `w`×`h` centered at `c`, rotated by `rot`, fully inside
/// the annular sector (`a0, a1, r0, r1`) with `margin` points to spare?
/// (RingScan's check: the outer circle at the corners, the inner one at
/// the point of each edge closest to the center, the straight sides at the
/// corners and edge midpoints.)
pub fn rect_fits(
    geo: &Geometry,
    c: Pos2,
    (w, h): (f32, f32),
    rot: f32,
    (a0, a1, r0, r1): (f32, f32, f32, f32),
    margin: f32,
) -> bool {
    let (s, co) = rot.sin_cos();
    let (hw, hh) = (w * 0.5, h * 0.5);
    let probes = [
        (-hw, -hh),
        (hw, -hh),
        (hw, hh),
        (-hw, hh),
        (0.0, -hh),
        (0.0, hh),
        (-hw, 0.0),
        (hw, 0.0),
    ];
    let at = |(x, y): (f32, f32)| Pos2::new(c.x + x * co - y * s, c.y + x * s + y * co);
    for k in 0..4 {
        let (p, q) = (at(probes[k]), at(probes[(k + 1) % 4]));
        if dist_to_segment(geo.center, p, q) < r0 + margin {
            return false;
        }
    }
    for probe in probes {
        let p = at(probe);
        let (r, ang) = geo.polar(p);
        if r < r0 + margin || r > r1 - margin {
            return false;
        }
        let rel = (ang - a0).rem_euclid(TAU);
        let span = a1 - a0;
        if span < TAU - 1e-3 && (rel > span || rel * r < margin || (span - rel) * r < margin) {
            return false;
        }
    }
    true
}

/// Distance from `c` to the segment `p`–`q`.
fn dist_to_segment(c: Pos2, p: Pos2, q: Pos2) -> f32 {
    let d = q - p;
    let t = ((c - p).dot(d) / d.length_sq().max(1e-12)).clamp(0.0, 1.0);
    (p + d * t).distance(c)
}

/// The overview's block labels: "10.0.3.0/24" over "12 online", inside
/// each block's arc where both lines fit (see the module docs). Returns
/// the labels and whether every non-empty block got one.
pub fn block_labels(
    painter: &egui::Painter,
    geo: &Geometry,
    tr: Tr,
    stats: &BlockStats,
    fills: &dyn Fn(u32) -> Color32,
) -> (Vec<Label>, bool) {
    let (b0, b1) = geo.band(BLOCKS);
    let mut out = Vec::new();
    let mut all = true;
    for k in 0..geo.block_count() {
        let Some((a0, a1)) = geo.block_span(k) else {
            continue;
        };
        // Quick reject: the arc is far too short for any text.
        if (a1 - a0) * b0 < 40.0 {
            all = false;
            continue;
        }
        let Some((s, _)) = geo.block_range(k) else {
            continue;
        };
        let o = std::net::Ipv4Addr::from(s & !0xFF).octets();
        let cidr = format!("{}.{}.{}.0/24", o[0], o[1], o[2]);
        let online = stats.online.get(k as usize).copied().unwrap_or(0);
        let fill = fills(k);
        let ink = crate::colors::text_on(fill);
        let dim = crate::colors::mix(fill, ink, 0.72);
        let g1 = painter.layout_no_wrap(cidr, theme::semibold(12.0), ink);
        let g2 = painter.layout_no_wrap(
            tr.online_count(u64::from(online)),
            FontId::proportional(11.0),
            dim,
        );
        let mid = (a0 + a1) * 0.5;
        let rot = tangential(mid);
        let (h1, h2) = (g1.size().y, g2.size().y);
        let w = g1.size().x.max(g2.size().x);
        let c = geo.point((b0 + b1) * 0.5, mid);
        let sector = (a0, a1, b0, b1);
        let (s_, co) = rot.sin_cos();
        let ydir = vec2(-s_, co);
        if rect_fits(geo, c, (w, h1 + h2), rot, sector, 4.0) {
            let c1 = c - ydir * (h2 * 0.5);
            let c2 = c + ydir * (h1 * 0.5);
            out.push(Label::centered(g1, c1, rot));
            out.push(Label::centered(g2, c2, rot));
        } else if rect_fits(geo, c, (g1.size().x, h1), rot, sector, 3.0) {
            out.push(Label::centered(g1, c, rot));
        } else {
            all = false;
        }
    }
    (out, all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::KnownCtx;
    use crate::settings::ColorMode;
    use eframe::egui::{Rect, pos2};
    use lanring_core::host::{AliveBy, Host};
    use lanring_engine::ScanEvent;
    use std::net::Ipv4Addr;

    /// Runs one pass with LanRing's fonts installed.
    fn run(ctx: &egui::Context, f: impl FnMut(&mut egui::Ui)) {
        crate::theme::install(ctx);
        ctx.run_ui(egui::RawInput::default(), |_| {})
            .textures_delta
            .clear();
        ctx.run_ui(egui::RawInput::default(), f)
            .textures_delta
            .clear();
    }

    /// Separating-axis test for two convex quads.
    fn overlap(a: &[Pos2; 4], b: &[Pos2; 4]) -> bool {
        for poly in [a, b] {
            for k in 0..4 {
                let e = poly[(k + 1) % 4] - poly[k];
                let n = vec2(-e.y, e.x);
                let proj = |p: &[Pos2; 4]| {
                    let v: Vec<f32> = p.iter().map(|q| q.to_vec2().dot(n)).collect();
                    (
                        v.iter().copied().fold(f32::INFINITY, f32::min),
                        v.iter().copied().fold(f32::NEG_INFINITY, f32::max),
                    )
                };
                let (a0, a1) = proj(a);
                let (b0, b1) = proj(b);
                if a1 <= b0 + 0.01 || b1 <= a0 + 0.01 {
                    return false;
                }
            }
        }
        true
    }

    fn dense_view() -> NetView {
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
        // Every address alive, a third of them named: far more than fit.
        for last in 1..255u8 {
            let mut h = Host::new(Ipv4Addr::new(192, 168, 77, last));
            h.state = HostState::Alive;
            h.alive_by = AliveBy::ARP;
            if last % 3 == 0 {
                h.names.mdns = Some(format!("device-with-a-long-name-{last}"));
            }
            h.is_gateway = last == 1;
            v.apply(ScanEvent::HostFound(h), &ctx, 0.0);
        }
        v
    }

    #[test]
    fn names_never_overlap_and_stay_in_the_rect() {
        let ctx = egui::Context::default();
        let v = dense_view();
        let rect = Rect::from_min_size(pos2(0.0, 0.0), vec2(560.0, 760.0));
        let f = u32::from(Ipv4Addr::new(192, 168, 77, 0));
        let geo = Geometry::new(rect, f, 256, f, 256);
        assert!(geo.radius >= LABELS_MIN_R);
        let pal = crate::theme::pal(false);
        let look = Look {
            pal: &pal,
            mode: ColorMode::Type,
            visible: None,
        };
        let sel = u32::from(Ipv4Addr::new(192, 168, 77, 100));
        let mut labels = Vec::new();
        run(&ctx, |ui| {
            let painter = ui.painter().clone();
            labels = name_labels(&painter, &v, &geo, &look, (Some(sel), None));
        });
        assert!(labels.len() > 20, "{} labels", labels.len());
        assert!(labels.len() < 254);
        for (i, a) in labels.iter().enumerate() {
            let ca = a.corners();
            for p in ca {
                assert!(
                    rect.expand(0.5).contains(p),
                    "label {i} leaves the rect at {p:?}"
                );
                // Outside the service rings.
                assert!(geo.polar(p).0 >= NAMES * geo.radius, "label {i} too far in");
            }
            for b in &labels[i + 1..] {
                assert!(!overlap(&ca, &b.corners()), "labels overlap");
            }
        }
        // The selected host and the gateway always get theirs.
        let at = |ip: u32| {
            let (a0, a1) = geo.slot_span(ip - f);
            geo.point(name_radius(&geo), (a0 + a1) * 0.5)
        };
        for ip in [sel, f + 1] {
            let p = at(ip);
            assert!(
                labels
                    .iter()
                    .any(|l| l.corners().iter().any(|c| c.distance(p) < 30.0)),
                "no label near {}",
                Ipv4Addr::from(ip)
            );
        }
        // Small rings have no names.
        let small = Geometry::new(
            Rect::from_min_size(Pos2::ZERO, vec2(300.0, 300.0)),
            f,
            256,
            f,
            256,
        );
        let mut none = vec![1];
        run(&ctx, |ui| {
            none = name_labels(ui.painter(), &v, &small, &look, (None, None))
                .iter()
                .map(|_| 1)
                .collect();
        });
        assert!(none.is_empty());
    }

    #[test]
    fn radial_labels_are_upright_and_start_at_r0() {
        let ctx = egui::Context::default();
        let rect = Rect::from_center_size(pos2(400.0, 400.0), vec2(700.0, 700.0));
        let geo = Geometry::new(rect, 0, 256, 0, 256);
        run(&ctx, |ui| {
            let g = ui.painter().layout_no_wrap(
                "name".into(),
                FontId::proportional(11.5),
                Color32::WHITE,
            );
            for a in [0.3f32, 1.5, 2.9, 3.4, 4.7, 6.0] {
                let l = radial(&geo, g.clone(), 300.0, a);
                // Upright: the text's "down" never points up on screen.
                let (s, c) = l.angle.sin_cos();
                let down = vec2(-s, c);
                assert!(down.y >= -1e-3 || a.sin().abs() < 0.2, "a {a}");
                // The inner end of the box sits at r0.
                let r_min = l
                    .corners()
                    .iter()
                    .map(|p| geo.polar(*p).0)
                    .fold(f32::INFINITY, f32::min);
                assert!((r_min - 300.0).abs() < 1.0, "a {a}: {r_min}");
            }
        });
    }

    #[test]
    fn fits_and_tangents() {
        let rect = Rect::from_center_size(pos2(0.0, 0.0), vec2(424.0, 424.0));
        let geo = Geometry::new(rect, 0, 1024, 0, 1024);
        let (b0, b1) = geo.band(BLOCKS);
        let sector = (0.0, TAU / 4.0, b0, b1);
        let mid = TAU / 8.0;
        let c = geo.point((b0 + b1) * 0.5, mid);
        assert!(rect_fits(
            &geo,
            c,
            (60.0, 14.0),
            tangential(mid),
            sector,
            3.0
        ));
        assert!(!rect_fits(
            &geo,
            c,
            (400.0, 14.0),
            tangential(mid),
            sector,
            3.0
        ));
        assert!(!rect_fits(
            &geo,
            c,
            (20.0, 80.0),
            tangential(mid),
            sector,
            3.0
        ));
        // Upright on the lower half.
        assert!((tangential(PI) - 0.0).abs() < 1e-6);
        assert!((tangential(0.2) - 0.2).abs() < 1e-6);
    }
}
