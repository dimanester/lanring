//! The LanRing logo, rasterized from code.
//!
//! One source of truth for the artwork: `build.rs` includes this file (via
//! `#[path]`) to write the multi-size `.ico` that is embedded into the exe,
//! and the app calls [`render`] at run time for the window and taskbar icon.
//! It must therefore stay dependency-free and use only `core`/`std`.
//!
//! The logo is the app's ring map in miniature: a ring of equal segments
//! (addresses of a subnet), most of them dim and a few lit in host colors,
//! around a slate disc with a radar sweep, drawn clockwise from 12 o'clock
//! like the ring itself. Small sizes use eight wide segments so the shape
//! stays readable at 16 px. Every pixel is supersampled (8×8) for clean
//! anti-aliased edges.

#![allow(dead_code)]

/// Dim (empty address) segment color.
const DIM: [u8; 3] = [0xA9, 0xB4, 0xC8];
/// Center disc color (slate blue).
const CENTER: [u8; 3] = [0x3A, 0x48, 0x6B];
/// Radar sweep color inside the disc.
const SWEEP: [u8; 3] = [0x60, 0xCD, 0xFF];

/// Lit segments for the 24-segment ring: (index, color).
const LIT_24: &[(usize, [u8; 3])] = &[
    (0, [0x2F, 0x7C, 0xF6]),
    (1, [0x2F, 0x7C, 0xF6]),
    (4, [0x12, 0xB5, 0x9E]),
    (7, [0xF5, 0x9E, 0x0B]),
    (10, [0x12, 0xB5, 0x9E]),
    (13, [0xE8, 0x4C, 0x8B]),
    (14, [0x2F, 0x7C, 0xF6]),
    (17, [0xF5, 0x9E, 0x0B]),
    (20, [0x12, 0xB5, 0x9E]),
];

/// Lit segments for the 8-segment ring of small icons.
const LIT_8: &[(usize, [u8; 3])] = &[
    (0, [0x2F, 0x7C, 0xF6]),
    (3, [0x12, 0xB5, 0x9E]),
    (5, [0xF5, 0x9E, 0x0B]),
];

/// Renders the logo as `size`×`size` RGBA8 pixels (straight alpha, rows top
/// to bottom).
pub fn render(size: u32) -> Vec<u8> {
    let n = size.max(1) as usize;
    let small = size <= 24;
    let style = if small {
        Style {
            segments: 8,
            lit: LIT_8,
            center_r: 0.40,
            ring: (0.58, 1.0),
            gap_px: 1.2,
            sweep: false,
        }
    } else {
        Style {
            segments: 24,
            lit: LIT_24,
            center_r: 0.40,
            ring: (0.52, 1.0),
            gap_px: (n as f32 / 64.0).max(1.0),
            sweep: true,
        }
    };
    let half = n as f32 / 2.0;
    const SS: usize = 8;
    let mut out = vec![0u8; n * n * 4];
    for py in 0..n {
        for px in 0..n {
            // Straight-alpha accumulation over the subsamples.
            let mut acc = [0f32; 4];
            for sy in 0..SS {
                for sx in 0..SS {
                    let x = px as f32 + (sx as f32 + 0.5) / SS as f32 - half;
                    let y = py as f32 + (sy as f32 + 0.5) / SS as f32 - half;
                    if let Some(rgb) = sample(x, y, half, &style) {
                        acc[0] += f32::from(rgb[0]);
                        acc[1] += f32::from(rgb[1]);
                        acc[2] += f32::from(rgb[2]);
                        acc[3] += 1.0;
                    }
                }
            }
            let i = (py * n + px) * 4;
            if acc[3] > 0.0 {
                out[i] = (acc[0] / acc[3]).round() as u8;
                out[i + 1] = (acc[1] / acc[3]).round() as u8;
                out[i + 2] = (acc[2] / acc[3]).round() as u8;
                out[i + 3] = (acc[3] / (SS * SS) as f32 * 255.0).round() as u8;
            }
        }
    }
    out
}

struct Style {
    segments: usize,
    lit: &'static [(usize, [u8; 3])],
    /// Disc radius and ring radii, as fractions of the half size.
    center_r: f32,
    ring: (f32, f32),
    /// Gap between segments, in pixels of the final image.
    gap_px: f32,
    /// Draw the radar sweep wedge in the disc.
    sweep: bool,
}

/// Color of the point `(x, y)` (pixels from the icon center), if covered.
fn sample(x: f32, y: f32, half: f32, s: &Style) -> Option<[u8; 3]> {
    let r = (x * x + y * y).sqrt();
    // A hair inside the edge so the ring is not clipped by the bitmap.
    let rn = r / (half - 0.25);
    // Clockwise from 12 o'clock, in degrees 0..360.
    let mut deg = x.atan2(-y).to_degrees();
    if deg < 0.0 {
        deg += 360.0;
    }
    if rn <= s.center_r {
        if s.sweep && rn > 0.08 {
            // A wedge trailing the 12 o'clock line counter-clockwise,
            // fading out over 70 degrees.
            let behind = 360.0 - deg;
            if behind < 70.0 {
                let t = 1.0 - behind / 70.0;
                return Some(mix(CENTER, SWEEP, 0.85 * t));
            }
        }
        return Some(CENTER);
    }
    let (ri, ro) = s.ring;
    if rn < ri || rn > ro {
        return None;
    }
    let step = 360.0 / s.segments as f32;
    let idx = ((deg / step) as usize).min(s.segments - 1);
    let a0 = idx as f32 * step;
    // Gaps are a constant pixel width: convert to an angle at radius r.
    let gap_deg = (s.gap_px / 2.0 / r.max(1.0)).to_degrees();
    if deg < a0 + gap_deg || deg > a0 + step - gap_deg {
        return None;
    }
    let color = s
        .lit
        .iter()
        .find(|(i, _)| *i == idx)
        .map(|(_, c)| *c)
        .unwrap_or(DIM);
    Some(color)
}

fn mix(a: [u8; 3], b: [u8; 3], t: f32) -> [u8; 3] {
    let m = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    [m(a[0], b[0]), m(a[1], b[1]), m(a[2], b[2])]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_every_size() {
        for size in [16, 24, 32, 48, 64, 256] {
            let px = render(size);
            assert_eq!(px.len(), (size * size * 4) as usize);
            // The center pixel is the opaque disc.
            let c = ((size / 2 * size + size / 2) * 4) as usize;
            assert_eq!(px[c + 3], 255);
            // The corners are transparent.
            assert_eq!(px[3], 0);
        }
    }
}
