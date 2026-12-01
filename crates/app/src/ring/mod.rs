//! The ring map: every address of the scanned range is one slot around a
//! circle, clockwise from 12 o'clock (SPEC.md §4.2–4.4).
//!
//! # Contract
//!
//! The app talks to the ring only through [`show`]:
//!
//! ```text
//! pub fn show(ui: &mut Ui, state: &mut RingState, inp: RingInput<'_>) -> RingOutput
//! ```
//!
//! * [`RingState`] lives in the app, one per view: the mesh cache, the
//!   animation state (zoom, radar) and the zoom (the /24 block shown of a
//!   larger range). The app resets it when the view's range changes
//!   ([`RingState::reset`]) and sets the zoom through [`RingState::zoom`] /
//!   [`RingState::set_zoom`] (the harness `zoom` command, a ring click,
//!   the toolbar's breadcrumb); the ring animates the change.
//! * [`RingInput`] is everything the ring reads for one frame: the
//!   [`NetView`] (rows ascending by IP, `serial()` changes whenever
//!   something drawn changes), palette, strings, color mode, the ring
//!   layout (compact or uniform, [`layout`]), the selection, the host the table hovers, which rows pass the filter
//!   (`visible`, aligned with `view.rows()`; `None` = no filter), the
//!   app's clock (the same one `Row::found_at` uses), the time since the
//!   running scan started, the clock for "last seen", and whether
//!   animations are on.
//! * [`RingOutput`] says what happened: the hovered host (the table
//!   highlights it), a click, a double click, a secondary click on a host
//!   (`context`; the app opens the shared host menu on `response`), a
//!   zoom request, the probe points for the harness ([`Probes`]) and the
//!   rect drawn into.
//! * The ring never changes app state itself and never starts anything:
//!   selection, menus, launches and zooms go back through the output. It
//!   asks egui for repaints only while something moves.
//!
//! # Drawing
//!
//! The static part of a frame (tracks, cells, slivers, blocks) is one
//! [`Mesh`] built from [`mesh::DrawArc`]s and cached by (view serial,
//! geometry, theme, color mode, filter); per frame come the radar sweep
//! while scanning, the ping-in pulses, the highlights, the labels and the
//! center disc. A zoom between the overview and a block rebuilds the mesh
//! every frame of its 0.22 s from both scenes ([`mesh::ZoomMap`]); the
//! block's angle map opens from uniform (where the overview's slivers
//! are) to its layout on the way in.
//!
//! # Layout
//!
//! A block's slots sit where its [`layout::AngleMap`] puts them: compact
//! (hosts wide, empty runs thin) or uniform. The target map is cached by
//! (view serial, filter, block, layout); when it changes (the setting, a
//! host found during a scan, a filter that hides an offline device) the
//! shown map moves to it over [`layout::LAYOUT_SECS`] with the zoom's
//! ease, edge by edge. A change that comes while one runs waits for it to
//! end, so a scan finding hosts every few milliseconds moves the ring in
//! smooth steps instead of restarting (and stalling) the ease each frame.
//!
//! Modules: [`geometry`] (bands, slots, blocks, hit test), [`layout`] (the
//! angle map), [`mesh`] (tessellation, zoom map), [`scene`] (one block's
//! arcs), [`overview`] (the overview's arcs), [`labels`], [`paint`]
//! (overlays, center disc), [`tooltip`].

pub mod geometry;
pub mod labels;
pub mod layout;
pub mod mesh;
pub mod overview;
pub mod paint;
pub mod scene;
pub mod tooltip;

use std::hash::{Hash, Hasher};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Instant;

use eframe::egui::{self, Align2, FontId, Id, Mesh, Pos2, Rect, Sense, Shape, Ui};
use lanring_core::host::HostState;
use lanring_engine::{Phase, Progress};

use crate::colors;
use crate::i18n::Tr;
use crate::model::{NetView, Row};
use crate::settings::{ColorMode, RingLayout};
use crate::theme::Pal;

pub use geometry::{BLOCK, Geometry};
use geometry::{BLOCKS, DISC, HOSTS, SERVICES, STATE};
use layout::{AngleMap, LAYOUT_SECS};
use mesh::{DrawArc, ZOOM_SECS, ZoomMap, build_mesh, ease};
use overview::{BlockStats, block_color, overview_arcs};
use scene::{Look, Role, SceneArc, block_arcs, occupied, rows_in};

/// How long labels take to fade in after a zoom, seconds.
const LABEL_FADE_SECS: f64 = 0.18;

/// A running zoom animation.
#[derive(Clone, Copy, Debug, PartialEq)]
struct ZoomAnim {
    /// The block zoomed into or out of.
    block: u32,
    /// Overview → block.
    inward: bool,
    /// Start (the input's clock).
    start: f64,
}

impl ZoomAnim {
    fn progress(&self, now: f64) -> f32 {
        ((now - self.start) as f32 / ZOOM_SECS).clamp(0.0, 1.0)
    }

    fn done(&self, now: f64) -> bool {
        self.progress(now) >= 1.0
    }

    /// 0 = overview, 1 = block.
    fn zoom(&self, now: f64) -> f32 {
        let e = ease(self.progress(now));
        if self.inward { e } else { 1.0 - e }
    }
}

/// What the cached mesh was built for.
#[derive(Clone, Debug, PartialEq)]
struct CacheKey {
    serial: u64,
    geo: Geometry,
    dark: bool,
    mode: ColorMode,
    filter: u64,
}

/// What a block's target angle map was computed for.
#[derive(Clone, Debug, PartialEq)]
struct LayoutKey {
    serial: u64,
    filter: u64,
    first: u32,
    len: u32,
    layout: RingLayout,
}

/// The angle map a block shows, moving from `from` to `to` (see the
/// module docs).
#[derive(Clone, Debug)]
struct LayoutAnim {
    /// The block (first slot, slot count) the maps are for.
    first: u32,
    len: u32,
    from: AngleMap,
    to: AngleMap,
    /// Start of the move (the input's clock).
    start: f64,
    /// The target changed while this move ran: the next move starts
    /// where this one ends (even when no frame was drawn at that moment).
    queued: bool,
}

/// The mesh of a frame at rest.
struct MeshCache {
    key: CacheKey,
    mesh: Arc<Mesh>,
    extra: Vec<Shape>,
    stats: Option<BlockStats>,
}

/// Numbers for the harness log (performance).
#[derive(Clone, Copy, Debug, Default, PartialEq, serde::Serialize)]
pub struct RingStats {
    /// Time of the last mesh build, ms.
    pub mesh_ms: f32,
    /// Arcs and vertices of the last mesh.
    pub arcs: usize,
    pub vertices: usize,
    /// Labels drawn in the last frame.
    pub labels: usize,
    /// Mesh builds so far (cache misses and animation frames).
    pub builds: u64,
    /// The block shown uses an angle map other than uniform (compact, or
    /// on its way to or from it).
    pub compact: bool,
    /// The narrowest slot of a host in the block shown, degrees (0 in
    /// the overview or without hosts).
    pub min_host_deg: f32,
}

/// Per-view state of the ring (see the module docs).
#[derive(Default)]
pub struct RingState {
    zoom: Option<u32>,
    /// The zoom the last frame showed (a difference starts an animation).
    shown_zoom: Option<u32>,
    anim: Option<ZoomAnim>,
    /// When the last zoom ended (labels fade in after it).
    anim_end: Option<f64>,
    /// The geometry of the last frame (probes, hit tests between frames).
    geo: Option<Geometry>,
    cache: Option<MeshCache>,
    /// When the radar started, and when the scan it shows ended.
    radar_start: Option<f64>,
    radar_stop: Option<f64>,
    /// The highest progress shown in this scan (never goes back).
    progress_max: f32,
    /// The target angle map of the block shown, and what it is for.
    target: Option<(LayoutKey, AngleMap)>,
    /// The angle map shown, moving toward the target.
    lay: Option<LayoutAnim>,
    stats: RingStats,
}

impl RingState {
    /// Forgets everything (a new view).
    pub fn reset(&mut self) {
        *self = RingState::default();
    }

    /// The /24 block shown of a range larger than [`BLOCK`], if zoomed
    /// in.
    pub fn zoom(&self) -> Option<u32> {
        self.zoom
    }

    /// Zooms into block `b` (0-based /24 block of the range, counted from
    /// the /24 of its first address) or out. Ignored for a block the
    /// range does not have.
    pub fn set_zoom(&mut self, b: Option<u32>) {
        self.zoom = b;
    }

    /// Probe points of the last frame.
    pub fn probes(&self) -> Option<Probes> {
        self.geo.clone().map(|geo| Probes { geo })
    }

    /// Performance numbers of the last frame.
    pub fn stats(&self) -> RingStats {
        self.stats
    }

    /// The target angle map of block `first .. first + len` (cached).
    fn layout_target(
        &mut self,
        view: &NetView,
        (first, len): (u32, u32),
        look: &Look<'_>,
        layout: RingLayout,
        filter: u64,
    ) -> AngleMap {
        let key = LayoutKey {
            serial: view.serial(),
            filter,
            first,
            len,
            layout,
        };
        if let Some((k, m)) = &self.target
            && *k == key
        {
            return m.clone();
        }
        let map = match layout {
            RingLayout::Uniform => AngleMap::uniform(),
            RingLayout::Compact => AngleMap::compact(&occupied(view, first, len, look)),
        };
        self.target = Some((key, map.clone()));
        map
    }

    /// The angle map block `first .. first + len` shows at `now`, moving
    /// toward `target`, and whether it is still moving. Another block, or
    /// animations off, snaps to the target.
    fn layout_shown(
        &mut self,
        (first, len): (u32, u32),
        target: AngleMap,
        now: f64,
        animate: bool,
    ) -> (AngleMap, bool) {
        let lay = match &mut self.lay {
            Some(l) if l.first == first && l.len == len && animate => l,
            _ => {
                self.lay = Some(LayoutAnim {
                    first,
                    len,
                    from: target.clone(),
                    to: target.clone(),
                    start: f64::NEG_INFINITY,
                    queued: false,
                });
                return (target, false);
            }
        };
        let progress = |start: f64| ((now - start) as f32 / LAYOUT_SECS).clamp(0.0, 1.0);
        if lay.to == target {
            // (A change that went back before it was shown.)
            lay.queued = false;
        } else if progress(lay.start) < 1.0 {
            lay.queued = true;
        } else {
            let end = lay.start + f64::from(LAYOUT_SECS);
            lay.start = if lay.queued { end } else { now };
            lay.queued = false;
            lay.from = std::mem::replace(&mut lay.to, target);
        }
        let p = progress(lay.start);
        if p >= 1.0 {
            return (lay.to.clone(), false);
        }
        (AngleMap::lerp(&lay.from, &lay.to, len, ease(p)), true)
    }
}

/// What the ring reads for one frame (see the module docs).
pub struct RingInput<'a> {
    pub view: &'a NetView,
    pub pal: &'a Pal,
    pub tr: Tr,
    pub color_mode: ColorMode,
    /// How a block spaces its addresses (compact or uniform).
    pub layout: RingLayout,
    pub selected: Option<Ipv4Addr>,
    pub hovered_from_table: Option<Ipv4Addr>,
    /// Rows that pass the filter, aligned with `view.rows()`; `None` = no
    /// filter (everything shows).
    pub visible: Option<&'a [bool]>,
    /// The app's clock in seconds (the clock of `Row::found_at`).
    pub time: f64,
    /// Seconds since the running scan started (0 when none runs).
    pub elapsed: f64,
    /// Unix seconds now ("last seen … ago").
    pub now_unix: i64,
    /// Unix seconds to local seconds (dates in the tooltip).
    pub local_time: fn(i64) -> i64,
    /// Animations are on (radar, pulses, the zoom).
    pub animate: bool,
    /// A popup (menu) was open when the frame started: a click that
    /// closes it must not also select.
    pub popup_was_open: bool,
}

/// What a click hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingHit {
    /// The center disc.
    Center,
    /// A slot with a host row.
    Host(Ipv4Addr),
    /// A slot without one (no response).
    Empty(Ipv4Addr),
    /// A /24 block of the overview.
    Block(u32),
    /// Nothing (outside the ring).
    None,
}

/// What happened in the ring this frame (see the module docs).
pub struct RingOutput {
    /// The host row under the pointer.
    pub hovered: Option<Ipv4Addr>,
    /// A primary click.
    pub clicked: Option<RingHit>,
    /// A double click on a host.
    pub double_clicked: Option<Ipv4Addr>,
    /// A secondary click on a host: open the host menu on `response`.
    pub context: Option<Ipv4Addr>,
    /// Zoom into a block (`Some(Some(b))`) or out (`Some(None)`).
    pub zoom: Option<Option<u32>>,
    /// The ring's interaction response (for the context menu).
    pub response: Option<egui::Response>,
    /// Probe points for the harness.
    pub probes: Option<Probes>,
    /// The rect the ring drew into.
    pub rect: Rect,
}

/// Probe points for the harness: `center`, `host:<ip>`, `slot:<n>`,
/// `block:<n>`.
#[derive(Clone, Debug)]
pub struct Probes {
    geo: Geometry,
}

impl Probes {
    /// The screen point of a probe name (without the `@`): a host's or a
    /// slot's cell (its sliver in the overview), a block's arc (overview
    /// only), the center.
    pub fn point(&self, name: &str) -> Option<Pos2> {
        let g = &self.geo;
        if name == "center" {
            return Some(g.center);
        }
        if let Some(ip) = name.strip_prefix("host:") {
            let ip: Ipv4Addr = ip.parse().ok()?;
            return g.slot_of(ip).map(|s| g.slot_point(s));
        }
        if let Some(n) = name.strip_prefix("slot:") {
            let n: u32 = n.parse().ok()?;
            return (n < g.len).then(|| g.slot_point(n));
        }
        if let Some(b) = name.strip_prefix("block:") {
            let b: u32 = b.parse().ok()?;
            if !g.overview() {
                return None;
            }
            let (a0, a1) = g.block_span(b)?;
            let (r0, r1) = g.band(BLOCKS);
            return Some(g.point((r0 + r1) * 0.5, (a0 + a1) * 0.5));
        }
        None
    }
}

/// The toolbar's breadcrumb while zoomed into a block: the range and the
/// block ("10.0.0.0/20", "10.0.3.0/24").
pub fn breadcrumb(view: &NetView, zoom: Option<u32>) -> Option<(String, String)> {
    let range = view.range?;
    let (rf, rl) = span(&range);
    if rl <= BLOCK {
        return None;
    }
    let (s, _) = geometry::block_range(rf, rl, zoom?)?;
    Some((range.to_string(), cidr24(s)))
}

/// The first and last address of block `b` of the view's range (the
/// block [`RingState::set_zoom`] takes).
pub fn block_bounds(view: &NetView, b: u32) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let (rf, rl) = span(&view.range?);
    let (s, e) = geometry::block_range(rf, rl, b)?;
    Some((Ipv4Addr::from(s), Ipv4Addr::from(e)))
}

/// First address and length of a range (clamped to `u32`).
fn span(range: &lanring_core::addr::RangeSpec) -> (u32, u32) {
    (
        u32::from(range.first()),
        range.size().min(u64::from(u32::MAX)) as u32,
    )
}

/// "a.b.c.0/24" of an address.
fn cidr24(addr: u32) -> String {
    let o = Ipv4Addr::from(addr & !0xFF).octets();
    format!("{}.{}.{}.0/24", o[0], o[1], o[2])
}

/// One number for the scan's progress (0..1) from the engine's per-phase
/// progress: each phase owns a share of the bar, in the order the engine
/// reports them (sweep, ports, names, titles, confirmation). A phase can
/// come back when a late host turns up; the caller keeps the maximum.
pub fn overall_progress(p: Option<Progress>) -> f32 {
    let Some(p) = p else { return 0.0 };
    let (base, share) = match p.phase {
        Phase::Preparing => (0.0, 0.02),
        Phase::Sweep => (0.02, 0.40),
        Phase::Ports => (0.42, 0.28),
        Phase::Names => (0.70, 0.12),
        Phase::Http => (0.82, 0.08),
        Phase::Confirm => (0.90, 0.08),
        Phase::Finishing => (0.98, 0.02),
    };
    let within = if p.total == 0 {
        0.0
    } else {
        (p.done as f32 / p.total as f32).clamp(0.0, 1.0)
    };
    (base + share * within).clamp(0.0, 1.0)
}

/// A hash of the filter, for the mesh cache.
fn filter_hash(visible: Option<&[bool]>) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    match visible {
        None => 0u8.hash(&mut h),
        Some(v) => {
            1u8.hash(&mut h);
            v.hash(&mut h);
        }
    }
    h.finish()
}

/// The arcs of a zoom between the overview (`ov`) and block `(s, e)`
/// (`bl`) at zoom amount `map.p` (see [`mesh::ZoomMap`]): overview arcs
/// fade out under the map, block arcs fade in, and the hosts' cells slide
/// from the overview's host ring (`hosts`, screen radii) to the main band
/// (`state`).
fn transition_arcs(
    ov: &[SceneArc],
    bl: &[SceneArc],
    map: ZoomMap,
    (s, e): (u32, u32),
    hosts: (f32, f32),
    state: (f32, f32),
) -> Vec<DrawArc> {
    let p = map.p;
    let mut out = Vec::with_capacity(ov.len() + bl.len());
    for a in ov {
        if a.role == Role::Host && (s..=e).contains(&a.addr) {
            continue;
        }
        let arc = DrawArc {
            a0: map.outer(a.arc.a0),
            a1: map.outer(a.arc.a1),
            ..a.arc
        };
        out.push(arc.faded(1.0 - p));
    }
    let slide = |r: f32| {
        let t = (r - state.0) / (state.1 - state.0).max(1e-3);
        let from = hosts.0 + t * (hosts.1 - hosts.0);
        from + (r - from) * p
    };
    for a in bl {
        let mut arc = DrawArc {
            a0: map.inner(a.arc.a0),
            a1: map.inner(a.arc.a1),
            ..a.arc
        };
        if a.role == Role::Host {
            arc.r0 = slide(arc.r0);
            arc.r1 = slide(arc.r1);
            out.push(arc.widened(overview::SLIVER_MIN_PX));
        } else {
            out.push(arc.faded(p));
        }
    }
    out
}

/// Draws the ring and handles its input (see the module docs).
pub fn show(ui: &mut Ui, state: &mut RingState, inp: RingInput<'_>) -> RingOutput {
    let rect = ui.max_rect();
    let mut out = RingOutput {
        hovered: None,
        clicked: None,
        double_clicked: None,
        context: None,
        zoom: None,
        response: None,
        probes: None,
        rect,
    };
    let pal = inp.pal;
    let tr = inp.tr;
    let view = inp.view;
    let painter = ui.painter_at(rect);
    let resp = ui.interact(rect, Id::unique("ring"), Sense::click());
    let Some(range) = view.range else {
        state.geo = None;
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            tr.s.ring_empty,
            FontId::proportional(15.0),
            pal.text_dim,
        );
        out.response = Some(resp);
        return out;
    };
    let now = inp.time;
    let (rf, rl) = span(&range);

    // Zoom bookkeeping: a changed zoom starts an animation.
    if rl <= BLOCK
        || state
            .zoom
            .is_some_and(|b| b >= geometry::block_count(rf, rl))
    {
        state.zoom = None;
    }
    if state.zoom != state.shown_zoom {
        state.anim = match (state.shown_zoom, state.zoom) {
            (None, Some(b)) if inp.animate => Some(ZoomAnim {
                block: b,
                inward: true,
                start: now,
            }),
            (Some(b), None) if inp.animate => Some(ZoomAnim {
                block: b,
                inward: false,
                start: now,
            }),
            _ => None,
        };
        if state.anim.is_none() {
            state.anim_end = Some(now);
        }
        state.shown_zoom = state.zoom;
    }
    if state.anim.is_some_and(|a| a.done(now)) {
        state.anim = None;
        state.anim_end = Some(now);
    }
    let (first, len, _, _) = geometry::slots(rf, rl, state.zoom);
    let mut geo = Geometry::new(rect, first, len, rf, rl);
    let look = Look {
        pal,
        mode: inp.color_mode,
        visible: inp.visible,
    };
    let filter = filter_hash(inp.visible);
    let mut animating = false;

    // The block's angle map (the zoom brings its own, below).
    if geo.overview() || state.anim.is_some() {
        state.lay = None;
    } else {
        let target = state.layout_target(view, (first, len), &look, inp.layout, filter);
        let (map, moving) = state.layout_shown((first, len), target, now, inp.animate);
        geo = geo.with_map(map);
        animating |= moving;
    }
    state.stats.compact = !geo.map.is_uniform();
    state.stats.min_host_deg = match geo.overview() {
        true => 0.0,
        false => rows_in(view, first, len)
            .filter_map(|i| view.rows().get(i))
            .filter_map(|r| geo.slot_of(r.ip()))
            .filter(|&s| geo.run_of(s).is_none())
            .map(|s| {
                let (a0, a1) = geo.slot_span(s);
                (a1 - a0).to_degrees()
            })
            .min_by(f32::total_cmp)
            .unwrap_or(0.0),
    };

    // Hit test (not while a zoom runs).
    let hit = match (state.anim, resp.hover_pos()) {
        (None, Some(p)) => geo.hit(p, view),
        _ => RingHit::None,
    };

    // The static mesh: cached at rest, rebuilt every frame of a zoom.
    let mut stats: Option<BlockStats> = None;
    if let Some(anim) = state.anim {
        animating = true;
        let p = anim.zoom(now);
        let ov_geo = Geometry::new(rect, rf, rl, rf, rl);
        let ov_stats = BlockStats::of(view, &ov_geo);
        let (s, e) = ov_geo.block_range(anim.block).unwrap_or((rf, rf));
        // The block opens from uniform (on the overview's slivers) to its
        // layout as it zooms in.
        let target = state.layout_target(view, (s, e - s + 1), &look, inp.layout, filter);
        let map = AngleMap::lerp(&AngleMap::uniform(), &target, e - s + 1, p);
        let bl_geo = Geometry::new(rect, s, e - s + 1, rf, rl).with_map(map);
        let (ov_arcs, _) = overview_arcs(view, &ov_geo, &look, &ov_stats);
        let (bl_arcs, _) = block_arcs(view, &bl_geo, &look);
        let (a0, a1) = ov_geo.block_span(anim.block).unwrap_or((0.0, 0.0));
        let map = ZoomMap { p, a0, a1 };
        let started = Instant::now();
        let arcs = transition_arcs(
            &ov_arcs,
            &bl_arcs,
            map,
            (s, e),
            geo.band(HOSTS),
            geo.band(STATE),
        );
        let (mesh, extra) = build_mesh(&arcs, geo.center);
        state.stats.mesh_ms = started.elapsed().as_secs_f32() * 1000.0;
        state.stats.arcs = arcs.len();
        state.stats.vertices = mesh.vertices.len();
        state.stats.builds += 1;
        painter.add(Shape::mesh(mesh));
        painter.extend(extra);
        stats = geo.overview().then_some(ov_stats);
    } else {
        let key = CacheKey {
            serial: view.serial(),
            geo: geo.clone(),
            dark: pal.dark,
            mode: inp.color_mode,
            filter,
        };
        if state.cache.as_ref().is_none_or(|c| c.key != key) {
            let started = Instant::now();
            let (arcs, mut extra, st) = if geo.overview() {
                let st = BlockStats::of(view, &geo);
                let (a, x) = overview_arcs(view, &geo, &look, &st);
                (a, x, Some(st))
            } else {
                let (a, x) = block_arcs(view, &geo, &look);
                (a, x, None)
            };
            let draw: Vec<DrawArc> = arcs.iter().map(|a| a.arc).collect();
            let (mesh, outlines) = build_mesh(&draw, geo.center);
            extra.splice(0..0, outlines);
            state.stats.mesh_ms = started.elapsed().as_secs_f32() * 1000.0;
            state.stats.arcs = draw.len();
            state.stats.vertices = mesh.vertices.len();
            state.stats.builds += 1;
            state.cache = Some(MeshCache {
                key,
                mesh: Arc::new(mesh),
                extra,
                stats: st,
            });
        }
        if let Some(c) = &state.cache {
            painter.add(Shape::Mesh(Arc::clone(&c.mesh)));
            painter.extend(c.extra.iter().cloned());
            stats = c.stats.clone();
        }
    }

    // Radar sweep while scanning, fading out after it.
    if view.running && inp.animate {
        if state.radar_start.is_none() {
            state.radar_start = Some(now);
            state.progress_max = 0.0;
        }
        state.radar_stop = None;
    } else if state.radar_start.is_some() && state.radar_stop.is_none() {
        state.radar_stop = Some(now);
    }
    if let Some(start) = state.radar_start {
        let alpha = match state.radar_stop {
            Some(stop) => 1.0 - ((now - stop) as f32 / paint::RADAR_FADE_SECS),
            None => 1.0,
        };
        if alpha <= 0.0 || !inp.animate {
            state.radar_start = None;
            state.radar_stop = None;
        } else {
            animating = true;
            let outer = if geo.overview() { HOSTS.1 } else { SERVICES.1 };
            let radii = (DISC * geo.radius, outer * geo.radius + 3.0);
            painter.extend(paint::radar(
                &geo,
                paint::radar_head(now - start),
                radii,
                alpha,
                pal,
            ));
        }
    }

    // Ping-in pulses of hosts just found.
    if inp.animate && state.anim.is_none() {
        let radii = geo.band(if geo.overview() { HOSTS } else { STATE });
        for i in rows_in(view, geo.first, geo.len) {
            let r = &view.rows()[i];
            let age = (now - r.found_at) as f32;
            if !(0.0..paint::PULSE_SECS).contains(&age) || !look.shown(i) {
                continue;
            }
            let (Some(slot), Some(color)) = (geo.slot_of(r.ip()), look.row_color(r)) else {
                continue;
            };
            if let Some(s) = paint::pulse(&geo, geo.slot_span(slot), radii, color, age) {
                painter.add(s);
                animating = true;
            }
        }
    }

    // Highlights: selection, then the hovered host (ring or table).
    let hover_ip = match hit {
        RingHit::Host(ip) => Some(ip),
        _ => inp.hovered_from_table,
    };
    if state.anim.is_none() {
        let highlight = |ip: Ipv4Addr, strong: bool| -> Vec<Shape> {
            let Some(slot) = geo.slot_of(ip) else {
                return Vec::new();
            };
            let base = view.row(ip).and_then(|r| {
                let c = look.row_color(r)?;
                (r.host.state == HostState::Alive).then_some(c)
            });
            if geo.overview() {
                let c = base.unwrap_or_else(|| colors::unknown_color(pal.dark));
                paint::sliver_highlight(&geo, u32::from(ip), c, pal, strong)
            } else {
                paint::slot_highlight(&geo, geo.slot_span(slot), base, pal, strong)
            }
        };
        if let RingHit::Block(b) = hit
            && let Some(span) = geo.block_span(b)
        {
            painter.extend(paint::block_highlight(&geo, span, pal));
        }
        if let Some(sel) = inp.selected {
            painter.extend(highlight(sel, true));
        }
        if let Some(h) = hover_ip.filter(|&h| Some(h) != inp.selected) {
            painter.extend(highlight(h, false));
        }
        if let RingHit::Empty(ip) = hit
            && let Some(slot) = geo.slot_of(ip)
        {
            // A compact run lights up as the one gap it is.
            let span = geo
                .run_of(slot)
                .map_or_else(|| geo.slot_span(slot), |run| geo.run_span(run));
            painter.extend(paint::slot_highlight(&geo, span, None, pal, false));
        }
    }

    // Labels (hidden during a zoom, fading in after it).
    state.stats.labels = 0;
    if state.anim.is_none() {
        let alpha = state.anim_end.map_or(1.0, |end| {
            ((now - end) / LABEL_FADE_SECS).clamp(0.0, 1.0) as f32
        });
        if alpha < 1.0 {
            animating = true;
        }
        let mut shapes = Vec::new();
        if geo.overview() {
            let st = stats.clone().unwrap_or_default();
            let max = st.max_online();
            let fills =
                |k: u32| block_color(st.online.get(k as usize).copied().unwrap_or(0), max, &look);
            let (blocks, all) = labels::block_labels(&painter, &geo, tr, &st, &fills);
            state.stats.labels = blocks.len();
            shapes.extend(labels::label_shapes(&blocks, alpha));
            if !all {
                shapes.extend(labels::label_shapes(
                    &labels::quarter_labels(&painter, &geo, pal),
                    alpha,
                ));
            }
        } else {
            let sel = inp.selected.map(u32::from);
            let hov = hover_ip.map(u32::from);
            let names = labels::name_labels(&painter, view, &geo, &look, (sel, hov));
            state.stats.labels = names.len();
            shapes.extend(labels::label_shapes(&names, alpha));
            shapes.extend(labels::label_shapes(
                &labels::quarter_labels(&painter, &geo, pal),
                alpha,
            ));
        }
        painter.extend(shapes);
    }

    // Center disc.
    let zoomed = state.zoom;
    let disc_text = center_text(view, &geo, &inp, state, zoomed);
    let text_alpha = match state.anim {
        Some(a) => ((a.progress(now) - 0.35) / 0.65).clamp(0.0, 1.0),
        None => 1.0,
    };
    paint::center_disc(
        &painter,
        &geo,
        pal,
        &disc_text,
        hit == RingHit::Center,
        text_alpha,
    );

    // Input.
    if matches!(hit, RingHit::Host(_) | RingHit::Block(_))
        || (hit == RingHit::Center && zoomed.is_some())
    {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    if let RingHit::Host(ip) = hit {
        out.hovered = Some(ip);
    }
    if resp.clicked() && !inp.popup_was_open && state.anim.is_none() {
        out.clicked = Some(hit);
        match hit {
            RingHit::Center if zoomed.is_some() => out.zoom = Some(None),
            RingHit::Block(b) => out.zoom = Some(Some(b)),
            _ => {}
        }
    }
    if resp.double_clicked()
        && let RingHit::Host(ip) = hit
    {
        out.double_clicked = Some(ip);
    }
    if resp.secondary_clicked()
        && let RingHit::Host(ip) = hit
    {
        out.context = Some(ip);
    }

    // Tooltip.
    if let Some(p) = resp.hover_pos()
        && !egui::Popup::is_any_open(ui.ctx())
        && state.anim.is_none()
    {
        let target = match hit {
            RingHit::Host(ip) => view.row(ip).map(|r| {
                let hidden = view.index_of(ip).is_some_and(|i| !look.shown(i));
                if hidden && r.host.state == HostState::OfflineKnown {
                    tooltip::TipTarget::Empty(ip, Some(r))
                } else {
                    tooltip::TipTarget::Host(r)
                }
            }),
            RingHit::Empty(ip) => Some(empty_tip(view, &geo, ip)),
            RingHit::Block(b) => Some(tooltip::TipTarget::Block(b)),
            RingHit::Center | RingHit::None => None,
        };
        if let Some(t) = target {
            tooltip::show(ui.ctx(), p, t, &inp, &geo, stats.as_ref());
        }
    }

    if animating {
        ui.ctx().request_repaint();
    }
    state.geo = Some(geo);
    out.probes = state.probes();
    out.response = Some(resp);
    out
}

/// The tooltip of an empty address: the whole run in the compact layout
/// (with the known devices hidden in it), else the address itself (with
/// the known device a filter hides there).
fn empty_tip<'a>(view: &'a NetView, geo: &Geometry, ip: Ipv4Addr) -> tooltip::TipTarget<'a> {
    let offline = |r: &&Row| r.host.state == HostState::OfflineKnown;
    match geo.slot_of(ip).and_then(|s| geo.run_of(s)) {
        Some((s, e)) if e > s => {
            let known = view
                .rows()
                .get(rows_in(view, geo.first.wrapping_add(s), e - s + 1))
                .unwrap_or_default()
                .iter()
                .filter(offline)
                .collect();
            tooltip::TipTarget::Run(geo.addr(s), geo.addr(e), known)
        }
        _ => tooltip::TipTarget::Empty(ip, view.row(ip).filter(offline)),
    }
}

/// What the center disc says this frame.
fn center_text(
    view: &NetView,
    geo: &Geometry,
    inp: &RingInput<'_>,
    state: &mut RingState,
    zoomed: Option<u32>,
) -> paint::CenterText {
    let tr = inp.tr;
    let pal = inp.pal;
    let (online, new, offline) = match zoomed {
        Some(_) => {
            let mut c = (0u64, 0u64, 0u64);
            for r in &view.rows()[rows_in(view, geo.first, geo.len)] {
                match r.host.state {
                    HostState::Alive => c.0 += 1,
                    HostState::OfflineKnown => c.2 += 1,
                    _ => {}
                }
                if r.new && r.host.state != HostState::OfflineKnown {
                    c.1 += 1;
                }
            }
            c
        }
        None => {
            let c = view.counts();
            (u64::from(c.online), u64::from(c.new), u64::from(c.offline))
        }
    };
    let title = match zoomed {
        Some(_) => cidr24(geo.first),
        None => view.range.map(|r| r.to_string()).unwrap_or_default(),
    };
    let up_hint = zoomed.map(|_| tr.s.ring_overview.to_string());
    if view.running {
        let p = overall_progress(view.progress).max(state.progress_max);
        state.progress_max = p;
        paint::CenterText {
            title,
            big: tr.count(online),
            word: tr.scanning_percent(f64::from(p)),
            word_color: pal.accent,
            sub: vec![(tr.secs((inp.elapsed * 1000.0) as u64), pal.text_faint)],
            up_hint,
            progress: Some(p),
        }
    } else {
        let mut sub = Vec::new();
        if new > 0 {
            sub.push((tr.n_new(new), colors::new_color(pal.dark)));
        }
        if offline > 0 {
            sub.push((tr.offline_count(offline), pal.text_faint));
        }
        paint::CenterText {
            title,
            big: tr.count(online),
            word: tr.online_word(online).to_string(),
            word_color: pal.text_dim,
            sub,
            up_hint,
            progress: None,
        }
    }
}

#[cfg(test)]
mod tests;
