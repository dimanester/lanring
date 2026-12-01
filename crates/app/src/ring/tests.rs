//! Tests of the ring as a whole: the zoom transition, progress, probes,
//! hit tests and the tooltip on the demo network, whole frames of `show`
//! (no repaint at rest), and the mesh cost of a /16 overview. Geometry,
//! tessellation, scenes and labels have their own tests next to the code.

use std::f32::consts::TAU;
use std::sync::Arc;

use eframe::egui::{Context, RawInput, pos2, vec2};
use lanring_core::Lang;
use lanring_core::host::{AliveBy, DeviceKind, Host};
use lanring_core::synth::DEMO_NOW;
use lanring_engine::{LinkScope, ScanEvent, ScanJob, ScanRequest, SimBackend};

use super::*;
use crate::model::KnownCtx;
use crate::theme;

/// The demo network (instant virtual time), all events applied at time 0.
fn demo_view(wide: bool) -> NetView {
    let backend = Arc::new(SimBackend::demo(7, wide));
    let mut job = ScanJob::start(backend, ScanRequest::default(), Arc::new(|| {})).expect("demo");
    job.join();
    let ctx = KnownCtx {
        network: None,
        flag_new: false,
        now: DEMO_NOW,
    };
    let mut v = NetView::new();
    v.begin();
    for e in job.try_iter() {
        v.apply(e, &ctx, 0.0);
    }
    assert!(!v.running);
    v
}

/// A view of `range` with `n` alive hosts spread over it.
fn spread_view(range: &str, n: u32) -> NetView {
    let spec: lanring_core::addr::RangeSpec = range.parse().unwrap();
    let (first, len) = span(&spec);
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
            link: LinkScope::OnLink,
            batches: len / 256,
            addresses: len,
        },
        &ctx,
        0.0,
    );
    // Ascending, so the model's re-sort per insert stays cheap.
    for k in 0..n {
        let off = (u64::from(k) * u64::from(len) / u64::from(n)) as u32 + 1;
        let mut h = Host::new(Ipv4Addr::from(first + off.min(len - 1)));
        h.state = HostState::Alive;
        h.alive_by = AliveBy::ARP;
        h.kind = DeviceKind::ALL[(k % 16) as usize];
        v.apply(ScanEvent::HostFound(h), &ctx, -10.0);
    }
    v.running = false;
    v
}

/// A context with LanRing's fonts installed (they apply from the next
/// pass).
fn ctx() -> Context {
    let ctx = Context::default();
    theme::install(&ctx);
    ctx.run_ui(RawInput::default(), |_| {})
        .textures_delta
        .clear();
    ctx
}

fn raw(time: f64, size: (f32, f32)) -> RawInput {
    RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(size.0, size.1))),
        time: Some(time),
        ..RawInput::default()
    }
}

fn input<'a>(view: &'a NetView, pal: &'a Pal, time: f64) -> RingInput<'a> {
    RingInput {
        view,
        pal,
        tr: Tr::new(Lang::En),
        color_mode: ColorMode::Type,
        layout: RingLayout::Compact,
        selected: None,
        hovered_from_table: None,
        visible: None,
        time,
        elapsed: 0.0,
        now_unix: DEMO_NOW,
        local_time: |t| t,
        animate: true,
        popup_was_open: false,
    }
}

/// Runs one frame of `show` on a 560×760 ring; returns whether the frame
/// asked for a repaint.
fn frame(ctx: &Context, state: &mut RingState, inp: RingInput<'_>) -> bool {
    let time = inp.time;
    let mut inp = Some(inp);
    let mut out = ctx.run_ui(raw(time, (560.0, 760.0)), |ui| {
        if let Some(inp) = inp.take() {
            let _ = show(ui, state, inp);
        }
    });
    out.textures_delta.clear();
    out.viewport_output
        .values()
        .any(|v| v.repaint_delay < std::time::Duration::from_secs(1))
}

#[test]
fn transition_starts_in_the_block_and_ends_as_the_block() {
    let v = demo_view(true);
    let rect = Rect::from_min_size(Pos2::ZERO, vec2(560.0, 760.0));
    let spec = v.range.unwrap();
    let (rf, rl) = span(&spec);
    assert_eq!(rl, 1024);
    let ov = Geometry::new(rect, rf, rl, rf, rl);
    let pal = theme::pal(false);
    let look = Look {
        pal: &pal,
        mode: ColorMode::Type,
        visible: None,
    };
    let st = BlockStats::of(&v, &ov);
    let (s, e) = ov.block_range(1).unwrap();
    let bl = Geometry::new(rect, s, e - s + 1, rf, rl);
    let (ov_arcs, _) = overview_arcs(&v, &ov, &look, &st);
    let (bl_arcs, _) = block_arcs(&v, &bl, &look);
    let (a0, a1) = ov.block_span(1).unwrap();
    let hosts = ov.band(HOSTS);
    let state = ov.band(STATE);
    let block_hosts: Vec<&SceneArc> = bl_arcs.iter().filter(|a| a.role == Role::Host).collect();
    assert!(!block_hosts.is_empty(), "the demo has hosts in block 1");

    // p = 0: the block's host cells sit on the overview's slivers.
    let start = transition_arcs(
        &ov_arcs,
        &bl_arcs,
        ZoomMap { p: 0.0, a0, a1 },
        (s, e),
        hosts,
        state,
    );
    for h in &block_hosts {
        let slot = ov.slot_of(Ipv4Addr::from(h.addr)).unwrap();
        let (o0, o1) = ov.slot_span(slot);
        let mid = (o0 + o1) * 0.5;
        assert!(
            start.iter().any(|d| (d.r0 - hosts.0).abs() < 0.01
                && (d.r1 - hosts.1).abs() < 0.01
                && ((d.a0 + d.a1) * 0.5 - mid).abs() < (o1 - o0) * 0.5),
            "no sliver for {}",
            Ipv4Addr::from(h.addr)
        );
    }
    // Block arcs other than hosts are invisible at p = 0.
    let faded = start.iter().filter(|d| {
        d.r0 >= ov.band(geometry::LATENCY).0 - 0.1 && d.r1 <= ov.band(geometry::LATENCY).1 + 0.1
    });
    assert!(faded.into_iter().all(|d| d.color.a() == 0));

    // p = 1: the block scene, with the overview gone.
    let end = transition_arcs(
        &ov_arcs,
        &bl_arcs,
        ZoomMap { p: 1.0, a0, a1 },
        (s, e),
        hosts,
        state,
    );
    let visible: Vec<&DrawArc> = end.iter().filter(|d| d.color.a() > 0).collect();
    let want: Vec<&DrawArc> = bl_arcs
        .iter()
        .map(|a| &a.arc)
        .filter(|d| d.color.a() > 0)
        .collect();
    assert_eq!(visible.len(), want.len());
    for (got, want) in visible.iter().zip(want) {
        assert!((got.a0 - want.a0).abs() < 1e-3 && (got.a1 - want.a1).abs() < 1e-3);
        assert!((got.r0 - want.r0).abs() < 1e-3 && (got.r1 - want.r1).abs() < 1e-3);
    }
}

#[test]
fn progress_only_goes_forward_through_the_phases() {
    use lanring_engine::{Phase, Progress};
    let at = |phase, done, total| {
        overall_progress(Some(Progress {
            phase,
            batch: 1,
            batches: 1,
            done,
            total,
            alive: 0,
            elapsed_ms: 0,
        }))
    };
    let seq = [
        at(Phase::Preparing, 0, 0),
        at(Phase::Sweep, 10, 254),
        at(Phase::Sweep, 254, 254),
        at(Phase::Ports, 0, 800),
        at(Phase::Ports, 800, 800),
        at(Phase::Names, 3, 10),
        at(Phase::Http, 2, 4),
        at(Phase::Confirm, 0, 5),
        at(Phase::Finishing, 1, 1),
    ];
    for w in seq.windows(2) {
        assert!(w[1] >= w[0] - 1e-6, "{seq:?}");
    }
    assert!(seq[8] <= 1.0 && seq[0] >= 0.0);
    assert_eq!(overall_progress(None), 0.0);
}

#[test]
fn breadcrumb_probes_and_overview_hits() {
    let v = demo_view(true);
    assert_eq!(breadcrumb(&v, None), None);
    let (range, block) = breadcrumb(&v, Some(1)).unwrap();
    assert_eq!(range, v.range.unwrap().to_string());
    assert!(block.ends_with(".0/24"));
    assert_eq!(breadcrumb(&v, Some(99)), None);
    let small = demo_view(false);
    assert_eq!(breadcrumb(&small, Some(0)), None);

    let rect = Rect::from_min_size(Pos2::ZERO, vec2(560.0, 760.0));
    let (rf, rl) = span(&v.range.unwrap());
    let geo = Geometry::new(rect, rf, rl, rf, rl);
    let probes = Probes { geo: geo.clone() };
    // Blocks: the probe hits its block.
    for b in 0..4 {
        let p = probes.point(&format!("block:{b}")).unwrap();
        assert_eq!(geo.hit(p, &v), RingHit::Block(b));
    }
    assert_eq!(probes.point("block:4"), None);
    // A host's sliver: the probe hits the host.
    for r in v.rows().iter().step_by(7) {
        let p = probes.point(&format!("host:{}", r.ip())).unwrap();
        assert_eq!(geo.hit(p, &v), RingHit::Host(r.ip()), "{}", r.ip());
    }
    // Far from any sliver in the host ring: the block.
    let empty_slot = (0..rl)
        .find(|&s| (s.saturating_sub(12)..s + 12).all(|t| v.row(Ipv4Addr::from(rf + t)).is_none()))
        .expect("a gap in the demo");
    let p = geo.slot_point(empty_slot);
    assert_eq!(geo.hit(p, &v), RingHit::Block(empty_slot / 256));
    // In a block: a host, an empty slot, a name on an empty slot.
    let blk = Geometry::new(rect, rf + 256, 256, rf, rl);
    let probes = Probes { geo: blk.clone() };
    assert_eq!(probes.point("block:1"), None);
    let r = v
        .rows()
        .iter()
        .find(|r| blk.slot_of(r.ip()).is_some())
        .unwrap();
    assert_eq!(
        blk.hit(probes.point(&format!("host:{}", r.ip())).unwrap(), &v),
        RingHit::Host(r.ip())
    );
    let empty = (0..256).find(|&s| v.row(blk.addr(s)).is_none()).unwrap();
    let (a0, a1) = blk.slot_span(empty);
    let a = (a0 + a1) * 0.5;
    assert_eq!(
        blk.hit(blk.point(0.55 * blk.radius, a), &v),
        RingHit::Empty(blk.addr(empty))
    );
    assert_eq!(blk.hit(blk.point(0.9 * blk.radius, a), &v), RingHit::None);
    assert_eq!(blk.hit(blk.center, &v), RingHit::Center);
}

#[test]
fn tooltip_lines_tell_the_whole_story() {
    let v = demo_view(false);
    let pal = theme::pal(false);
    let inp = input(&v, &pal, 100.0);
    // The gateway: MAC + vendor, kind, latency, evidence, services.
    let gw = v.rows().iter().find(|r| r.host.is_gateway).unwrap();
    let lines = tooltip::host_lines(gw, &inp);
    let all = lines.join("\n");
    assert!(lines[0].starts_with("MAC "), "{all}");
    assert!(all.contains("Gateway"), "{all}");
    assert!(all.contains("Latency"), "{all}");
    assert!(all.contains("Found via ARP"), "{all}");
    assert!(all.contains("Services: "), "{all}");
    // A host that only answered ARP says so.
    if let Some(arp) = v
        .rows()
        .iter()
        .find(|r| r.host.state == HostState::Alive && r.host.rtt_ms.is_none())
    {
        let l = tooltip::host_lines(arp, &inp).join("\n");
        assert!(l.contains("ARP only"), "{l}");
    }
    // Ukrainian.
    let mut uk = input(&v, &pal, 100.0);
    uk.tr = Tr::new(Lang::Uk);
    let l = tooltip::host_lines(gw, &uk).join("\n");
    assert!(
        l.contains("Затримка") && l.contains("Знайдено через"),
        "{l}"
    );
}

#[test]
fn frames_animate_then_rest() {
    let ctx = ctx();
    let v = demo_view(true);
    let pal = theme::pal(true);
    let mut state = RingState::default();
    // The overview at rest: no repaint asked (the first frame fades the
    // labels in).
    frame(&ctx, &mut state, input(&v, &pal, 10.0));
    assert!(
        !frame(&ctx, &mut state, input(&v, &pal, 11.0)),
        "repaint at rest"
    );
    let builds = state.stats().builds;
    frame(&ctx, &mut state, input(&v, &pal, 12.0));
    assert_eq!(state.stats().builds, builds, "the mesh is cached");
    assert!(
        state.stats().labels >= 4,
        "block labels: {:?}",
        state.stats()
    );
    assert!(state.probes().is_some());

    // Zoom into block 1: animates for 0.22 s, rebuilding the mesh.
    state.set_zoom(Some(1));
    assert!(frame(&ctx, &mut state, input(&v, &pal, 13.0)));
    assert!(state.anim.is_some());
    assert!(frame(&ctx, &mut state, input(&v, &pal, 13.1)));
    assert!(state.stats().builds > builds + 1);
    frame(&ctx, &mut state, input(&v, &pal, 13.3));
    assert!(state.anim.is_none());
    frame(&ctx, &mut state, input(&v, &pal, 14.0));
    assert!(
        !frame(&ctx, &mut state, input(&v, &pal, 15.0)),
        "repaint after the zoom"
    );
    assert_eq!(state.geo.as_ref().unwrap().len, 256);
    assert!(state.stats().labels > 4, "names in the block");

    // Without animations the zoom out is instant.
    let mut still = input(&v, &pal, 16.0);
    still.animate = false;
    state.set_zoom(None);
    frame(&ctx, &mut state, still);
    assert!(state.anim.is_none());
    assert!(state.geo.as_ref().unwrap().overview());

    // A block the range does not have is ignored.
    state.set_zoom(Some(9));
    frame(&ctx, &mut state, input(&v, &pal, 17.0));
    assert_eq!(state.zoom(), None);
}

#[test]
fn scanning_shows_the_radar_until_it_fades() {
    let ctx = ctx();
    let mut v = demo_view(false);
    let pal = theme::pal(false);
    let mut state = RingState::default();
    v.running = true;
    assert!(frame(&ctx, &mut state, input(&v, &pal, 1.0)));
    assert!(state.radar_start.is_some());
    v.running = false;
    assert!(frame(&ctx, &mut state, input(&v, &pal, 1.1)), "fading");
    frame(&ctx, &mut state, input(&v, &pal, 1.5));
    assert!(state.radar_start.is_none());
    assert!(!frame(&ctx, &mut state, input(&v, &pal, 2.0)));
    // A host found just now pulses (asks for frames) for 0.35 s.
    let found = spread_view("192.168.77.0/24", 10);
    let ctx = self::ctx();
    let mut state = RingState::default();
    let mut inp = input(&found, &pal, -9.9);
    inp.animate = true;
    assert!(frame(&ctx, &mut state, inp));
    // (egui runs one more pass after a pass that asked for one.)
    frame(&ctx, &mut state, input(&found, &pal, 0.0));
    assert!(!frame(&ctx, &mut state, input(&found, &pal, 0.1)));
}

/// SPEC.md §4.4: a /16 overview stays smooth. Its mesh (256 blocks plus
/// one sliver per alive host) is built once and cached; a zoom rebuilds it
/// every frame from both scenes. Prints the times for the README.
#[test]
fn a_16_overview_builds_fast() {
    let v = spread_view("10.0.0.0/16", 4000);
    assert_eq!(v.rows().len(), 4000);
    let rect = Rect::from_min_size(Pos2::ZERO, vec2(560.0, 760.0));
    let (rf, rl) = span(&v.range.unwrap());
    let geo = Geometry::new(rect, rf, rl, rf, rl);
    let pal = theme::pal(false);
    let look = Look {
        pal: &pal,
        mode: ColorMode::Type,
        visible: None,
    };
    let t = Instant::now();
    let rounds = 20;
    let mut verts = 0;
    for _ in 0..rounds {
        let st = BlockStats::of(&v, &geo);
        let (arcs, _) = overview_arcs(&v, &geo, &look, &st);
        let draw: Vec<DrawArc> = arcs.iter().map(|a| a.arc).collect();
        let (mesh, _) = build_mesh(&draw, geo.center);
        verts = mesh.vertices.len();
    }
    let ms = t.elapsed().as_secs_f64() * 1000.0 / f64::from(rounds);
    // One zoom frame: both scenes and the map.
    let t = Instant::now();
    for k in 0..rounds {
        let st = BlockStats::of(&v, &geo);
        let (ov, _) = overview_arcs(&v, &geo, &look, &st);
        let (s, e) = geo.block_range(3).unwrap();
        let bl_geo = Geometry::new(rect, s, e - s + 1, rf, rl);
        let (bl, _) = block_arcs(&v, &bl_geo, &look);
        let (a0, a1) = geo.block_span(3).unwrap();
        let p = k as f32 / rounds as f32;
        let arcs = transition_arcs(
            &ov,
            &bl,
            ZoomMap { p, a0, a1 },
            (s, e),
            geo.band(HOSTS),
            geo.band(STATE),
        );
        let _ = build_mesh(&arcs, geo.center);
    }
    let zoom_ms = t.elapsed().as_secs_f64() * 1000.0 / f64::from(rounds);
    println!(
        "/16 overview, 4000 hosts: mesh {ms:.2} ms ({verts} vertices), zoom frame {zoom_ms:.2} ms"
    );
    assert!(verts < 60_000, "{verts} vertices");
    assert!(ms < 60.0 && zoom_ms < 80.0, "{ms} / {zoom_ms} ms");
    // The hit test stays cheap over 4000 rows (binary search).
    let t = Instant::now();
    let mut hits = 0;
    for k in 0..10_000u32 {
        let a = TAU * k as f32 / 10_000.0;
        if let RingHit::Host(_) = geo.hit(geo.point(0.67 * geo.radius, a), &v) {
            hits += 1;
        }
    }
    let us = t.elapsed().as_secs_f64() * 1e6 / 10_000.0;
    println!("/16 overview hit test: {us:.2} µs, {hits} of 10000 on a sliver");
    assert!(hits > 0 && us < 50.0);
    let _ = pos2(0.0, 0.0);
}

/// Runs one frame of `show` in a `size` window with the pointer at `at`.
fn frame_at(
    ctx: &Context,
    state: &mut RingState,
    inp: RingInput<'_>,
    size: (f32, f32),
    at: Option<Pos2>,
) -> RingOutput {
    let mut raw = raw(inp.time, size);
    if let Some(p) = at {
        raw.events.push(eframe::egui::Event::PointerMoved(p));
    }
    let mut inp = Some(inp);
    let mut res = None;
    let mut out = ctx.run_ui(raw, |ui| {
        if let Some(inp) = inp.take() {
            res = Some(show(ui, state, inp));
        }
    });
    out.textures_delta.clear();
    res.expect("one pass")
}

/// Odd data never panics: no range at all, a /32, a /31, a /30, an empty
/// /16, hosts with very long, right-to-left and control-character names
/// and titles, every window size down to a sliver, with the pointer swept
/// over the whole ring (hit tests and the tooltip).
#[test]
fn odd_ranges_and_names_never_panic() {
    let ctx = ctx();
    let long = "x".repeat(300);
    let names = [
        long.as_str(),
        "\u{5e9}\u{5dc}\u{5d5}\u{5dd}-\u{5e2}\u{5d5}\u{5dc}\u{5dd} router",
        "\u{627}\u{644}\u{645}\u{648}\u{62c}\u{647}",
        "a\u{202e}evil\u{202c}b",
        "",
        "  ",
        "\u{1F5A8}\u{FE0F} printer",
    ];
    let mut views = vec![NetView::new()];
    for range in [
        "192.168.1.7/32",
        "192.168.1.6/31",
        "192.168.1.4/30",
        "10.0.0.0/16",
        "192.168.77.0/24",
        "10.1.0.0/22",
    ] {
        let n = match range {
            "10.0.0.0/16" => 0,
            "192.168.1.7/32" | "192.168.1.6/31" => 1,
            _ => 3,
        };
        let mut v = spread_view(range, n);
        // Names, titles and services on every host.
        let ctx_k = KnownCtx {
            network: None,
            flag_new: true,
            now: 0,
        };
        let ips: Vec<Ipv4Addr> = v.rows().iter().map(|r| r.ip()).collect();
        for (k, ip) in ips.into_iter().enumerate() {
            let mut h = v.row(ip).unwrap().host.clone();
            let name = names[k % names.len()].to_string();
            h.names.mdns = Some(name.clone());
            h.names.ssdp = Some(name.clone());
            h.http.push(lanring_core::host::HttpInfo {
                port: 80,
                tls: false,
                status: 200,
                title: Some(name),
                server: Some(long.clone()),
            });
            v.apply(ScanEvent::HostUpdated(h), &ctx_k, -10.0);
        }
        views.push(v);
    }
    let mut t = 0.0;
    let mut tick = || {
        t += 0.05;
        t
    };
    for v in &views {
        for dark in [false, true] {
            let pal = theme::pal(dark);
            for size in [(560.0, 760.0), (240.0, 400.0), (40.0, 30.0), (1.0, 1.0)] {
                let mut state = RingState::default();
                let out = frame_at(&ctx, &mut state, input(v, &pal, tick()), size, None);
                let rect = out.rect;
                let mut y = 0.0;
                while y <= size.1 {
                    let mut x = 0.0;
                    while x <= size.0 {
                        let mut inp = input(v, &pal, tick());
                        inp.tr = Tr::new(if dark { Lang::Uk } else { Lang::En });
                        let _ = frame_at(&ctx, &mut state, inp, size, Some(pos2(x, y)));
                        x += (size.0 / 23.0).max(1.0);
                    }
                    y += (size.1 / 19.0).max(1.0);
                }
                // The center and every probe resolve to points in the rect.
                if let Some(p) = state.probes() {
                    if let Some(c) = p.point("center") {
                        assert!(rect.expand(1.0).contains(c), "{c:?} {rect:?}");
                    }
                    for r in v.rows() {
                        let _ = p.point(&format!("host:{}", r.ip()));
                    }
                }
                // Zooming into each block (and a block that does not exist).
                for b in [Some(0), Some(1), Some(255), Some(u32::MAX), None] {
                    state.set_zoom(b);
                    let _ = frame_at(&ctx, &mut state, input(v, &pal, tick()), size, None);
                    let t2 = (0..10).map(|_| tick()).last().unwrap_or_default();
                    let _ = frame_at(&ctx, &mut state, input(v, &pal, t2), size, None);
                }
            }
        }
    }
    // Thousands of frames ran (0.05 s of ring time each).
    assert!(tick() > 500.0);
}

/// The compact layout on the demo /24: every host is a segment several
/// times a uniform slot wide, in address order; a probe on a host hits
/// it; every slot of a run of empty addresses hits that run, which the
/// tooltip names as one gap; more names fit than in the uniform layout.
#[test]
fn compact_layout_gives_hosts_room_and_runs_hover_as_one() {
    let v = demo_view(false);
    let rect = Rect::from_min_size(Pos2::ZERO, vec2(560.0, 760.0));
    let (rf, rl) = span(&v.range.unwrap());
    let pal = theme::pal(false);
    let look = Look {
        pal: &pal,
        mode: ColorMode::Type,
        visible: None,
    };
    let occ = occupied(&v, rf, rl, &look);
    let uni = Geometry::new(rect, rf, rl, rf, rl);
    let geo = uni.clone().with_map(AngleMap::compact(&occ));
    assert!(!geo.map.is_uniform());
    let hosts: Vec<u32> = (0..rl).filter(|&s| occ[s as usize]).collect();
    assert!(hosts.len() > 30, "{} hosts", hosts.len());
    let mut prev = -1.0;
    for &s in &hosts {
        let ip = geo.addr(s);
        let (a0, a1) = geo.slot_span(s);
        assert!(a0 > prev, "address order");
        prev = a0;
        assert!(a1 - a0 > 3.0 * uni.slot_angle(), "{ip}: {}", a1 - a0);
        assert_eq!(geo.hit(geo.slot_point(s), &v), RingHit::Host(ip));
        assert_eq!(geo.run_of(s), None);
    }
    // A run of empty addresses: one target from its first slot to its
    // last, with one tooltip for all of it.
    let (s, e) = (0..rl)
        .filter_map(|k| geo.run_of(k))
        .find(|&(s, e)| e > s + 4)
        .expect("a long gap in the demo");
    let inp = input(&v, &pal, 1.0);
    for k in s..=e {
        let ip = geo.addr(k);
        assert_eq!(geo.hit(geo.slot_point(k), &v), RingHit::Empty(ip));
        match empty_tip(&v, &geo, ip) {
            tooltip::TipTarget::Run(a, b, _) => {
                assert_eq!((a, b), (geo.addr(s), geo.addr(e)));
                let lines = tooltip::run_lines((a, b), &[], &inp);
                let want = format!("no response · {} addresses", e - s + 1);
                assert_eq!(lines[0], want);
                let title = tooltip::run_title(a, b);
                assert!(title.ends_with(&format!(" – .{}", e)), "{title}");
            }
            _ => panic!("no run tooltip at {ip}"),
        }
    }
    // The names band over a run is nothing; over a host, the host.
    let (a0, a1) = geo.run_span((s, e));
    let mid = (a0 + a1) * 0.5;
    assert_eq!(geo.hit(geo.point(0.9 * geo.radius, mid), &v), RingHit::None);
    // The uniform layout keeps M3's per-address targets.
    assert_eq!(uni.run_of(s), None);
    assert!(matches!(
        empty_tip(&v, &uni, uni.addr(s)),
        tooltip::TipTarget::Empty(..)
    ));
    // More hosts get a name.
    let ctx = ctx();
    let names = |layout: RingLayout| {
        let mut state = RingState::default();
        let mut inp = input(&v, &pal, 1.0);
        inp.layout = layout;
        frame(&ctx, &mut state, inp);
        state.stats()
    };
    let (c, u) = (names(RingLayout::Compact), names(RingLayout::Uniform));
    assert!(c.compact && !u.compact);
    assert!(c.labels > u.labels, "{} vs {} names", c.labels, u.labels);
    assert!(c.min_host_deg > 3.0 * u.min_host_deg, "{c:?} {u:?}");
}

/// Switching the layout moves the slots over LAYOUT_SECS with the ease
/// (monotonic at every step), then rests; a host found while a move runs
/// waits for it; without animations the layout snaps.
#[test]
fn layout_changes_animate_then_rest() {
    let ctx = ctx();
    let v = demo_view(false);
    let pal = theme::pal(true);
    let mut state = RingState::default();
    let at = |t: f64, layout: RingLayout| {
        let mut i = input(&v, &pal, t);
        i.layout = layout;
        i
    };
    frame(&ctx, &mut state, at(10.0, RingLayout::Compact));
    frame(&ctx, &mut state, at(10.5, RingLayout::Compact));
    assert!(!frame(&ctx, &mut state, at(11.0, RingLayout::Compact)));
    let compact = state.geo.clone().unwrap().map;
    assert!(!compact.is_uniform());
    // To uniform: moving for LAYOUT_SECS.
    assert!(frame(&ctx, &mut state, at(12.0, RingLayout::Uniform)));
    let mut prev_mid = None;
    for k in 1..8 {
        let t = 12.0 + f64::from(LAYOUT_SECS) * f64::from(k) / 8.0;
        assert!(frame(&ctx, &mut state, at(t, RingLayout::Uniform)), "{t}");
        let g = state.geo.clone().unwrap();
        let mut prev = -1.0;
        for s in 0..g.len {
            let (a0, a1) = g.slot_span(s);
            assert!(a0 >= prev - 1e-5 && a1 >= a0, "monotonic at {t}");
            prev = a1;
        }
        // The gateway (.1) slides steadily toward its uniform place.
        let (a0, a1) = g.slot_span(1);
        let mid = (a0 + a1) * 0.5;
        if let Some(p) = prev_mid {
            assert!(mid <= p + 1e-5, "{mid} after {p}");
        }
        prev_mid = Some(mid);
    }
    frame(&ctx, &mut state, at(12.5, RingLayout::Uniform));
    frame(&ctx, &mut state, at(12.6, RingLayout::Uniform));
    assert!(!frame(&ctx, &mut state, at(13.0, RingLayout::Uniform)));
    assert!(state.geo.as_ref().unwrap().map.is_uniform());
    // A change during a move waits for it, then follows from where it
    // ended (even when no frame ran at that moment).
    frame(&ctx, &mut state, at(14.0, RingLayout::Compact));
    let lay = state.lay.clone().unwrap();
    assert_eq!(lay.to, compact);
    frame(&ctx, &mut state, at(14.1, RingLayout::Uniform));
    assert!(state.lay.as_ref().unwrap().queued);
    frame(&ctx, &mut state, at(20.0, RingLayout::Uniform));
    let lay = state.lay.clone().unwrap();
    assert!(lay.to.is_uniform() && !lay.queued);
    assert!((lay.start - (14.0 + f64::from(LAYOUT_SECS))).abs() < 1e-9);
    // Without animations: at once.
    let mut still = at(21.0, RingLayout::Compact);
    still.animate = false;
    frame(&ctx, &mut state, still);
    assert_eq!(state.geo.as_ref().unwrap().map, compact);
}

/// Zooming into a block of the wide demo opens its angle map from
/// uniform (on the overview's slivers) to compact, and the block rests
/// compact.
#[test]
fn zoom_opens_the_block_into_its_layout() {
    let ctx = ctx();
    let v = demo_view(true);
    let pal = theme::pal(false);
    let mut state = RingState::default();
    frame(&ctx, &mut state, input(&v, &pal, 1.0));
    assert!(state.geo.as_ref().unwrap().overview());
    assert!(!state.stats().compact);
    state.set_zoom(Some(1));
    frame(&ctx, &mut state, input(&v, &pal, 2.0));
    frame(&ctx, &mut state, input(&v, &pal, 2.1));
    frame(&ctx, &mut state, input(&v, &pal, 2.5));
    frame(&ctx, &mut state, input(&v, &pal, 3.0));
    assert!(!frame(&ctx, &mut state, input(&v, &pal, 4.0)));
    let g = state.geo.clone().unwrap();
    assert_eq!(g.len, 256);
    assert!(!g.map.is_uniform() && state.stats().compact);
    // Back out: the overview is uniform again.
    state.set_zoom(None);
    frame(&ctx, &mut state, input(&v, &pal, 5.0));
    frame(&ctx, &mut state, input(&v, &pal, 6.0));
    assert!(state.geo.as_ref().unwrap().map.is_uniform());
}
