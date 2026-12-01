//! Ring and table colors.
//!
//! Colors are designed in OKLCH (perceptual lightness, chroma, hue) and
//! converted to sRGB, as in RingScan, so hues spaced around the wheel look
//! equally bright. Out-of-gamut colors keep their lightness and hue and
//! lose chroma until they fit.
//!
//! * **Type mode**: one of 12 fixed hues per device kind ([`kind_color`]);
//!   related kinds share one (phone and tablet, TV and media player, server
//!   and single-board computer), "unknown" is a neutral gray. This computer
//!   and the gateway have their own colors ([`self_color`],
//!   [`gateway_color`]).
//! * **State mode**: online, new, unconfirmed, offline known
//!   ([`state_color`]).
//! * **Latency**: a ramp from green (< 5 ms) over 20 and 50 ms to red
//!   (> 100 ms), gray when only ARP answered ([`latency_color`]).
//!
//! Every color is checked against both theme backgrounds in the tests
//! (a minimum contrast, so a slot never vanishes into the track).

use eframe::egui::Color32;
use lanring_core::host::{DeviceKind, HostState};

/// sRGB color from OKLCH (`l` 0..1, chroma ~0..0.37, hue in degrees),
/// reducing chroma until it fits the sRGB gamut.
pub fn oklch(l: f32, c: f32, h_deg: f32) -> Color32 {
    let h = h_deg.to_radians();
    let (sin, cos) = h.sin_cos();
    let mut lo = 0.0f32;
    let mut hi = c.max(0.0);
    if let Some(rgb) = oklab_to_srgb(l, hi * cos, hi * sin) {
        return to_color(rgb);
    }
    // Binary search for the largest chroma inside the gamut.
    for _ in 0..12 {
        let mid = (lo + hi) / 2.0;
        if oklab_to_srgb(l, mid * cos, mid * sin).is_some() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    to_color(oklab_to_srgb(l, lo * cos, lo * sin).unwrap_or([l, l, l]))
}

/// OKLab → gamma-encoded sRGB in 0..1, or None if outside the gamut.
fn oklab_to_srgb(l: f32, a: f32, b: f32) -> Option<[f32; 3]> {
    let l_ = l + 0.396_337_78 * a + 0.215_803_76 * b;
    let m_ = l - 0.105_561_346 * a - 0.063_854_17 * b;
    let s_ = l - 0.089_484_18 * a - 1.291_485_5 * b;
    let (l3, m3, s3) = (l_ * l_ * l_, m_ * m_ * m_, s_ * s_ * s_);
    let lin = [
        4.076_741_7 * l3 - 3.307_711_6 * m3 + 0.230_969_94 * s3,
        -1.268_438 * l3 + 2.609_757_4 * m3 - 0.341_319_38 * s3,
        -0.004_196_086_3 * l3 - 0.703_418_6 * m3 + 1.707_614_7 * s3,
    ];
    const EPS: f32 = 1e-4;
    if lin.iter().any(|&v| !(-EPS..=1.0 + EPS).contains(&v)) {
        return None;
    }
    Some(lin.map(|v| {
        let v = v.clamp(0.0, 1.0);
        if v <= 0.003_130_8 {
            12.92 * v
        } else {
            1.055 * v.powf(1.0 / 2.4) - 0.055
        }
    }))
}

fn to_color(rgb: [f32; 3]) -> Color32 {
    let q = |v: f32| (v.clamp(0.0, 1.0) * 255.0).round() as u8;
    Color32::from_rgb(q(rgb[0]), q(rgb[1]), q(rgb[2]))
}

/// Linear interpolation in gamma space (good enough for UI tints).
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color32::from_rgba_premultiplied(
        f(a.r(), b.r()),
        f(a.g(), b.g()),
        f(a.b(), b.b()),
        f(a.a(), b.a()),
    )
}

/// `top` (premultiplied, possibly translucent) composited over opaque `bg`.
pub fn over(top: Color32, bg: Color32) -> Color32 {
    let a = f32::from(top.a()) / 255.0;
    let f = |t: u8, b: u8| (f32::from(t) + f32::from(b) * (1.0 - a)).round().min(255.0) as u8;
    Color32::from_rgb(f(top.r(), bg.r()), f(top.g(), bg.g()), f(top.b(), bg.b()))
}

/// Relative luminance (0..1) of an opaque color, for picking label colors.
pub fn luminance(c: Color32) -> f32 {
    let lin = |v: u8| {
        let v = f32::from(v) / 255.0;
        if v <= 0.040_45 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(c.r()) + 0.7152 * lin(c.g()) + 0.0722 * lin(c.b())
}

/// Black or white text, whichever reads better on `bg`.
pub fn text_on(bg: Color32) -> Color32 {
    if luminance(bg) > 0.36 {
        Color32::from_rgb(0x1B, 0x1B, 0x1F)
    } else {
        Color32::WHITE
    }
}

// ---------------------------------------------------------------------------
// Device kinds
// ---------------------------------------------------------------------------

/// The 12 hue groups of the Type mode, in legend order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KindGroup {
    Router,
    Computer,
    Phone,
    Printer,
    Tv,
    Speaker,
    Camera,
    Nas,
    Server,
    Iot,
    Console,
    Apple,
}

impl KindGroup {
    /// All groups, in legend order.
    pub const ALL: [KindGroup; 12] = [
        KindGroup::Router,
        KindGroup::Computer,
        KindGroup::Phone,
        KindGroup::Printer,
        KindGroup::Tv,
        KindGroup::Speaker,
        KindGroup::Camera,
        KindGroup::Nas,
        KindGroup::Server,
        KindGroup::Iot,
        KindGroup::Console,
        KindGroup::Apple,
    ];

    /// The group of a kind (`None` = unknown, drawn gray).
    pub fn of(kind: DeviceKind) -> Option<KindGroup> {
        Some(match kind {
            DeviceKind::Router => KindGroup::Router,
            DeviceKind::Computer => KindGroup::Computer,
            DeviceKind::Phone | DeviceKind::Tablet => KindGroup::Phone,
            DeviceKind::Printer => KindGroup::Printer,
            DeviceKind::Tv | DeviceKind::Media => KindGroup::Tv,
            DeviceKind::Speaker => KindGroup::Speaker,
            DeviceKind::Camera => KindGroup::Camera,
            DeviceKind::Nas => KindGroup::Nas,
            DeviceKind::Server | DeviceKind::Sbc => KindGroup::Server,
            DeviceKind::Iot => KindGroup::Iot,
            DeviceKind::Console => KindGroup::Console,
            DeviceKind::Apple => KindGroup::Apple,
            DeviceKind::Unknown => return None,
        })
    }

    /// A representative kind of the group (legend glyph and name).
    pub fn kind(self) -> DeviceKind {
        match self {
            KindGroup::Router => DeviceKind::Router,
            KindGroup::Computer => DeviceKind::Computer,
            KindGroup::Phone => DeviceKind::Phone,
            KindGroup::Printer => DeviceKind::Printer,
            KindGroup::Tv => DeviceKind::Tv,
            KindGroup::Speaker => DeviceKind::Speaker,
            KindGroup::Camera => DeviceKind::Camera,
            KindGroup::Nas => DeviceKind::Nas,
            KindGroup::Server => DeviceKind::Server,
            KindGroup::Iot => DeviceKind::Iot,
            KindGroup::Console => DeviceKind::Console,
            KindGroup::Apple => DeviceKind::Apple,
        }
    }

    /// (lightness, chroma, hue) of the group on the light theme. Hues are
    /// spread around the wheel; lightness alternates a little so
    /// neighbors on the wheel stay apart.
    fn lch(self) -> (f32, f32, f32) {
        match self {
            KindGroup::Router => (0.60, 0.16, 255.0),
            KindGroup::Computer => (0.62, 0.15, 285.0),
            KindGroup::Phone => (0.66, 0.17, 330.0),
            KindGroup::Printer => (0.62, 0.12, 200.0),
            KindGroup::Tv => (0.64, 0.19, 18.0),
            KindGroup::Speaker => (0.72, 0.15, 55.0),
            KindGroup::Camera => (0.58, 0.20, 30.0),
            KindGroup::Nas => (0.70, 0.14, 160.0),
            KindGroup::Server => (0.60, 0.13, 130.0),
            KindGroup::Iot => (0.74, 0.15, 95.0),
            KindGroup::Console => (0.56, 0.17, 305.0),
            KindGroup::Apple => (0.66, 0.04, 250.0),
        }
    }
}

/// The Type-mode color of a device kind (gray for unknown).
pub fn kind_color(kind: DeviceKind, dark: bool) -> Color32 {
    match KindGroup::of(kind) {
        Some(g) => group_color(g, dark),
        None => unknown_color(dark),
    }
}

/// The color of a hue group; a little darker on the dark theme so the
/// saturated hues do not glare.
pub fn group_color(g: KindGroup, dark: bool) -> Color32 {
    let (l, c, h) = g.lch();
    if dark {
        oklch(l + 0.06, c * 0.92, h)
    } else {
        oklch(l, c, h)
    }
}

/// Devices of unknown kind.
pub fn unknown_color(dark: bool) -> Color32 {
    if dark {
        oklch(0.62, 0.0, 0.0)
    } else {
        oklch(0.66, 0.0, 0.0)
    }
}

/// This computer: the accent family, distinct from every kind hue.
pub fn self_color(dark: bool) -> Color32 {
    if dark {
        oklch(0.82, 0.12, 225.0)
    } else {
        oklch(0.48, 0.15, 250.0)
    }
}

/// The gateway: a deep teal, distinct from the router hue of other
/// routers (repeaters, access points).
pub fn gateway_color(dark: bool) -> Color32 {
    if dark {
        oklch(0.74, 0.13, 185.0)
    } else {
        oklch(0.52, 0.11, 185.0)
    }
}

// ---------------------------------------------------------------------------
// States
// ---------------------------------------------------------------------------

/// The State-mode color of a host: online, new (any new device that is
/// online), unconfirmed, offline known; `None` for no response (drawn as
/// the empty track).
pub fn state_color(state: HostState, new: bool, dark: bool) -> Option<Color32> {
    Some(match state {
        HostState::Alive if new => new_color(dark),
        HostState::Alive => online_color(dark),
        HostState::Unconfirmed => unconfirmed_color(dark),
        HostState::OfflineKnown => offline_color(dark),
        HostState::NoResponse => return None,
    })
}

/// Online.
pub fn online_color(dark: bool) -> Color32 {
    if dark {
        oklch(0.74, 0.15, 145.0)
    } else {
        oklch(0.60, 0.15, 145.0)
    }
}

/// A new (not yet acknowledged) device; also the "new" dot and pill.
pub fn new_color(dark: bool) -> Color32 {
    if dark {
        oklch(0.76, 0.16, 60.0)
    } else {
        oklch(0.66, 0.17, 55.0)
    }
}

/// A cached neighbor entry that has not answered (drawn striped).
pub fn unconfirmed_color(dark: bool) -> Color32 {
    if dark {
        oklch(0.78, 0.12, 90.0)
    } else {
        oklch(0.72, 0.13, 85.0)
    }
}

/// A remembered device that did not answer (drawn as an outline).
pub fn offline_color(dark: bool) -> Color32 {
    if dark {
        oklch(0.60, 0.01, 260.0)
    } else {
        oklch(0.62, 0.01, 260.0)
    }
}

/// The faint track of empty slots (alpha ≈ 0.06 of the text color).
pub fn track_color(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgba_unmultiplied(255, 255, 255, 16)
    } else {
        Color32::from_rgba_unmultiplied(0, 0, 0, 14)
    }
}

// ---------------------------------------------------------------------------
// Latency
// ---------------------------------------------------------------------------

/// Ramp stops: (milliseconds, OKLCH) from green to red.
const LATENCY_STOPS: [(f32, [f32; 3]); 4] = [
    (5.0, [0.70, 0.17, 145.0]),
    (20.0, [0.80, 0.16, 110.0]),
    (50.0, [0.74, 0.16, 65.0]),
    (100.0, [0.62, 0.20, 28.0]),
];

/// The latency color of a round trip in ms; `None` (only ARP answered, no
/// round trip) is gray.
pub fn latency_color(ms: Option<f32>, dark: bool) -> Color32 {
    let Some(ms) = ms.filter(|m| m.is_finite()) else {
        return unknown_color(dark);
    };
    let dl = if dark { 0.02 } else { -0.04 };
    let first = LATENCY_STOPS[0];
    let last = LATENCY_STOPS[LATENCY_STOPS.len() - 1];
    let pick = |c: [f32; 3]| oklch(c[0] + dl, c[1], c[2]);
    if ms <= first.0 {
        return pick(first.1);
    }
    if ms >= last.0 {
        return pick(last.1);
    }
    let i = LATENCY_STOPS
        .windows(2)
        .position(|w| ms < w[1].0)
        .unwrap_or(0);
    let (a, b) = (LATENCY_STOPS[i], LATENCY_STOPS[i + 1]);
    // Logarithmic between stops: 10 ms is about halfway from 5 to 20.
    let f = ((ms / a.0).ln() / (b.0 / a.0).ln()).clamp(0.0, 1.0);
    // Interpolate in OKLab (via a/b components) to avoid hue detours.
    let lab = |c: [f32; 3]| {
        let h = c[2].to_radians();
        [c[0], c[1] * h.cos(), c[1] * h.sin()]
    };
    let (la, lb) = (lab(a.1), lab(b.1));
    let l = la[0] + (lb[0] - la[0]) * f + dl;
    let aa = la[1] + (lb[1] - la[1]) * f;
    let bb = la[2] + (lb[2] - la[2]) * f;
    oklch(l, (aa * aa + bb * bb).sqrt(), bb.atan2(aa).to_degrees())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme;

    /// WCAG contrast ratio of two opaque colors.
    fn contrast(a: Color32, b: Color32) -> f32 {
        let (la, lb) = (luminance(a), luminance(b));
        let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn oklch_known_values() {
        assert_eq!(oklch(1.0, 0.0, 0.0), Color32::from_rgb(255, 255, 255));
        assert_eq!(oklch(0.0, 0.0, 0.0), Color32::from_rgb(0, 0, 0));
        // Out-of-gamut chroma is reduced, never panics.
        let c = oklch(0.9, 0.4, 260.0);
        assert!(c.b() >= c.r());
    }

    /// Every slot color stands out from the content background of both
    /// themes, and the 12 hues are told apart.
    #[test]
    fn colors_read_in_both_themes() {
        for dark in [false, true] {
            let bg = theme::pal(dark).bg;
            let mut seen: Vec<Color32> = Vec::new();
            for g in KindGroup::ALL {
                let c = group_color(g, dark);
                assert!(
                    contrast(c, bg) >= 1.9,
                    "{g:?} dark={dark}: {}",
                    contrast(c, bg)
                );
                assert!(!seen.contains(&c), "{g:?} repeats a color");
                seen.push(c);
            }
            for c in [
                unknown_color(dark),
                self_color(dark),
                gateway_color(dark),
                online_color(dark),
                new_color(dark),
                unconfirmed_color(dark),
                offline_color(dark),
                latency_color(Some(1.0), dark),
                latency_color(Some(30.0), dark),
                latency_color(Some(500.0), dark),
            ] {
                assert!(contrast(c, bg) >= 1.6, "dark={dark}: {c:?}");
            }
            // Text on a swatch (the "new" pill, legend badges) stays
            // readable with `text_on` (mid-tones sit near its threshold).
            for g in KindGroup::ALL {
                let c = group_color(g, dark);
                assert!(contrast(text_on(c), c) >= 2.5, "{g:?}");
            }
            assert!(contrast(text_on(new_color(dark)), new_color(dark)) >= 2.5);
        }
    }

    #[test]
    fn kinds_map_to_groups() {
        assert_eq!(KindGroup::of(DeviceKind::Tablet), Some(KindGroup::Phone));
        assert_eq!(KindGroup::of(DeviceKind::Sbc), Some(KindGroup::Server));
        assert_eq!(KindGroup::of(DeviceKind::Unknown), None);
        for g in KindGroup::ALL {
            assert_eq!(KindGroup::of(g.kind()), Some(g));
        }
        assert_eq!(kind_color(DeviceKind::Unknown, true), unknown_color(true));
    }

    #[test]
    fn latency_ramp_runs_green_to_red() {
        let fast = latency_color(Some(1.0), false);
        let slow = latency_color(Some(200.0), false);
        assert!(fast.g() > fast.r(), "{fast:?}");
        assert!(slow.r() > slow.g(), "{slow:?}");
        // Monotone in red between the stops.
        let mut last = 0u8;
        for ms in [5.0, 10.0, 20.0, 35.0, 50.0, 75.0, 100.0] {
            let r = latency_color(Some(ms), false).r();
            assert!(r + 8 >= last, "{ms}: {r} after {last}");
            last = r;
        }
        assert_eq!(latency_color(None, false), unknown_color(false));
        assert_eq!(latency_color(Some(f32::NAN), true), unknown_color(true));
        assert_eq!(state_color(HostState::NoResponse, false, false), None);
        assert_eq!(
            state_color(HostState::Alive, true, false),
            Some(new_color(false))
        );
    }
}
