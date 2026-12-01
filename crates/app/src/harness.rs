//! UI test harness: `lanring.exe --demo --script "cmd; cmd; ..."` (from
//! RingScan).
//!
//! The script drives the real app through egui's input pipeline, so tests
//! exercise exactly what a user would: [`Harness::drive`] runs in
//! `App::raw_input_hook` before every frame, removes the OS's own mouse,
//! keyboard and focus events (the window may pop up under the user's
//! cursor) and injects the scripted ones instead. Commands that are not
//! input (screenshots, settings, state dumps) are handed to the app as
//! [`AppCmd`]s, which it applies at the start of the same frame. The app
//! keeps repainting continuously while a script runs, except in an `idle`
//! window: there it must rest on its own, and the harness only wakes up
//! when the window ends (the log's `idle.frames` counts the frames drawn
//! in between: 0 means no repaint loop).
//!
//! Coordinates are egui points (pixels at 100 % scaling). A pointer target
//! can also be `@name`, a probe point the app publishes every frame:
//! `@host:<ip>` (the host's slot on the ring), `@slot:<n>`, `@block:<n>`
//! (a /24 block of a larger range), `@center` (the ring's center),
//! `@row:<ip>` (the host's row in the table, when visible) and
//! `@btn:<name>` (buttons, menu entries and settings: the list is in
//! the crate's README). Menus and popups record their probes through
//! [`probe`] from anywhere in the UI. A probe resolves against the last
//! frame's layout; a pointer command right after an app command of the
//! same frame (filter, chip, ...) waits one frame for the new layout.
//!
//! | command | effect |
//! |---|---|
//! | `wait <sec>` | let frames run |
//! | `wait-scan [timeout]` | until no scan runs (default 120 s) |
//! | `size <w> <h>` | resize the window's inner area |
//! | `move <x> <y>` / `move @probe` | move the pointer |
//! | `click [left\|right\|middle] <x> <y>\|@probe [left\|right\|middle]` | press + release (the button before or after the target) |
//! | `dblclick <x> <y>\|@probe` | double click |
//! | `scroll <dy>` | mouse wheel, points (positive = up) |
//! | `key <Name> [ctrl] [shift] [alt]` | egui key name (`Escape`, `F5`, `F2`, `ArrowDown`, `C`, ...) |
//! | `type <text>` | text input |
//! | `shot <file.png>` | screenshot (waits until written) |
//! | `lang uk\|en\|auto`, `theme light\|dark\|system`, `colors type\|state` | settings |
//! | `scan [range]` | what the Scan button does (`--demo`, or `--live` with a non-empty exclude list: plain scripts never start a real scan) |
//! | `stop` | stop the scan |
//! | `select <ip>\|none` | select a host |
//! | `filter <text>` | the search box (no text = clear) |
//! | `chip all\|online\|new\|offline` | the state chips |
//! | `zoom <block>\|out` | zoom the ring into a /24 block of a larger range |
//! | `export <file.csv\|file.json>` | export without the save dialog (a bare name goes to `%TEMP%\lanring-dev`) |
//! | `panel left\|table on\|off` | show or hide a panel |
//! | `set <key> <value>` | `ports <list\|default>`, `icmp <ms>`, `tcp <ms\|auto>`, `sweep <ms>`, `offline on\|off`, `new on\|off`, `names on\|off`, `gentle on\|off`, `probe-ports on\|off`, `exclude <list>`, `layout compact\|uniform`, `column <name> on\|off`, `sort <column> [asc\|desc]` |
//! | `log <file.json>` | dump state as JSON |
//! | `synth <range> <hosts>` | replace the view with a synthetic one: `hosts` alive hosts spread over `range` (`--demo` only; frame-time checks of a /16 overview) |
//! | `idle <sec>` | stop driving frames for `sec` seconds (see above) |
//! | `quit` | close the window |
//!
//! A script that is still running after [`MAX_RUNTIME`] quits on its own.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use eframe::egui::{
    Context, Event, Id, Key, Modifiers, MouseWheelSource, MouseWheelUnit, PointerButton, Pos2,
    RawInput, Rect, TouchPhase, Vec2, pos2, vec2,
};

/// Probe rects recorded through [`probe`] this frame.
#[derive(Clone, Default)]
struct UiProbes {
    on: bool,
    list: Vec<(String, Rect)>,
}

fn ui_probes_id() -> Id {
    Id::unique("lanring-harness-probes")
}

/// Turns [`probe`] on for this context (the app does it when a script
/// runs; otherwise recording costs nothing).
pub fn enable_probes(ctx: &Context) {
    ctx.data_mut(|d| d.get_temp_mut_or_default::<UiProbes>(ui_probes_id()).on = true);
}

/// Records the rect of an interactive element as `@btn:<name>` from
/// anywhere in the UI, including menus and popups that the app's own probe
/// lists do not reach. A no-op unless [`enable_probes`] was called.
pub fn probe(ctx: &Context, name: &str, rect: Rect) {
    ctx.data_mut(|d| {
        let p = d.get_temp_mut_or_default::<UiProbes>(ui_probes_id());
        if p.on {
            p.list.push((name.to_string(), rect));
        }
    });
}

/// The probes [`probe`] recorded since the last call (the app takes them
/// once per frame, after the UI ran).
pub fn take_probes(ctx: &Context) -> Vec<(String, Rect)> {
    ctx.data_mut(|d| {
        std::mem::take(&mut d.get_temp_mut_or_default::<UiProbes>(ui_probes_id()).list)
    })
}

/// Safety net: a script never runs longer than this (seconds).
pub const MAX_RUNTIME: f64 = 600.0;
/// A screenshot that does not arrive within this time (minimized window)
/// is reported in the log and skipped.
const SHOT_TIMEOUT: f64 = 10.0;

/// Where a pointer command goes.
#[derive(Clone, Debug, PartialEq)]
pub enum At {
    Point(Pos2),
    /// A named probe point published by the app (see the module docs).
    Probe(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Cmd {
    Wait(f64),
    WaitScan(f64),
    Size(Vec2),
    Move(At),
    Click(At, PointerButton),
    DblClick(At),
    Scroll(f32),
    Key(Key, Modifiers),
    Type(String),
    Shot(PathBuf),
    Lang(String),
    Theme(String),
    Colors(String),
    Scan(Option<String>),
    Stop,
    Select(Option<String>),
    Filter(String),
    Chip(String),
    Zoom(Option<u32>),
    Export(PathBuf),
    Panel(String, bool),
    Set(String, String),
    Log(PathBuf),
    /// `synth <range> <hosts>`: a synthetic view (demo only).
    Synth(String, u32),
    /// `idle <sec>`: stop driving frames for a while (see the module docs).
    Idle(f64),
    Quit,
}

/// Non-input commands, applied by the app.
#[derive(Clone, Debug, PartialEq)]
pub enum AppCmd {
    Resize(Vec2),
    Shot(PathBuf),
    Lang(String),
    Theme(String),
    Colors(String),
    Scan(Option<String>),
    Stop,
    Select(Option<String>),
    Filter(String),
    Chip(String),
    Zoom(Option<u32>),
    Export(PathBuf),
    Panel(String, bool),
    Set(String, String),
    Log(PathBuf),
    Synth(String, u32),
    /// An `idle` window starts (the app notes its frame count).
    IdleStart,
    /// The `idle` window of this many seconds ended.
    IdleEnd(f64),
    Quit,
}

/// Resolves a probe name to a screen point (see [`Harness::resolver`]).
pub type Resolver = Box<dyn Fn(&str) -> Option<Pos2>>;

pub struct Harness {
    cmds: Vec<Cmd>,
    idx: usize,
    /// Sub-step of a multi-frame command (click = press, release).
    step: u32,
    wait_until: Option<f64>,
    /// Screenshots requested but not yet written.
    pub shots_pending: Arc<AtomicUsize>,
    awaiting_shots: bool,
    shot_wait_since: Option<f64>,
    out: Vec<AppCmd>,
    started: Option<f64>,
    pub errors: Vec<String>,
    pub pointer: Option<Pos2>,
    /// Probe points of the last frame, set by the app.
    pub probes: HashMap<String, Pos2>,
    /// Resolves probes that are not in `probes` (`@host:<ip>`,
    /// `@slot:<n>`, `@block:<n>`: computed from the ring's geometry of
    /// the last frame), set by the app.
    pub resolver: Option<Resolver>,
    /// The end of the running `idle` window (frame time).
    idle_until: Option<f64>,
}

fn parse_f32(s: Option<&str>, what: &str) -> Result<f32, String> {
    s.ok_or_else(|| format!("missing {what}"))?
        .parse::<f32>()
        .map_err(|e| format!("bad {what}: {e}"))
}

fn key_by_name(name: &str) -> Option<Key> {
    let alias = match name.to_ascii_lowercase().as_str() {
        "esc" => "Escape",
        "del" => "Delete",
        "left" => "ArrowLeft",
        "right" => "ArrowRight",
        "up" => "ArrowUp",
        "down" => "ArrowDown",
        "return" => "Enter",
        _ => name,
    };
    Key::from_name(alias).or_else(|| {
        // Single letters are case-insensitive.
        let up = alias.to_ascii_uppercase();
        Key::from_name(&up)
    })
}

/// Parses a pointer target (`x y` or `@probe`) from the start of `tokens`;
/// returns it and the number of tokens used.
fn parse_at(tokens: &[&str]) -> Result<(At, usize), String> {
    match tokens.first() {
        Some(t) if t.starts_with('@') && t.len() > 1 => Ok((At::Probe(t[1..].to_string()), 1)),
        _ => {
            let x = parse_f32(tokens.first().copied(), "x")?;
            let y = parse_f32(tokens.get(1).copied(), "y")?;
            Ok((At::Point(pos2(x, y)), 2))
        }
    }
}

/// Parses one command; `rest` is the text after the command name.
fn parse_cmd(line: &str) -> Result<Cmd, String> {
    let line = line.trim();
    let (name, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    let rest = rest.trim();
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let mut args = rest.split_whitespace();
    let mut f = |what: &str| parse_f32(args.next(), what);
    Ok(match name.to_ascii_lowercase().as_str() {
        "wait" => Cmd::Wait(f64::from(f("seconds")?)),
        "wait-scan" => Cmd::WaitScan(if rest.is_empty() {
            120.0
        } else {
            f64::from(f("timeout")?)
        }),
        "size" => Cmd::Size(vec2(f("width")?, f("height")?)),
        "move" => Cmd::Move(parse_at(&tokens)?.0),
        "click" => {
            // The button may come first or last: `click right @x`,
            // `click @x right`, `click 10 20 middle`.
            let button_name = |t: &str| matches!(t, "left" | "right" | "middle");
            let (tokens, first) = match tokens.split_first() {
                Some((b, rest)) if button_name(b) => (rest, Some(*b)),
                _ => (&tokens[..], None),
            };
            let (p, used) = parse_at(tokens)?;
            let button = match first.or(tokens.get(used).copied()).unwrap_or("left") {
                "left" => PointerButton::Primary,
                "right" => PointerButton::Secondary,
                "middle" => PointerButton::Middle,
                b => return Err(format!("unknown button {b}")),
            };
            Cmd::Click(p, button)
        }
        "dblclick" => Cmd::DblClick(parse_at(&tokens)?.0),
        "scroll" => Cmd::Scroll(f("dy")?),
        "key" => {
            let mut it = rest.split_whitespace();
            let kname = it.next().ok_or("missing key name")?;
            let key = key_by_name(kname).ok_or_else(|| format!("unknown key {kname}"))?;
            let mut m = Modifiers::NONE;
            for modifier in it {
                match modifier.to_ascii_lowercase().as_str() {
                    "ctrl" => {
                        m.ctrl = true;
                        m.command = true;
                    }
                    "shift" => m.shift = true,
                    "alt" => m.alt = true,
                    other => return Err(format!("unknown modifier {other}")),
                }
            }
            Cmd::Key(key, m)
        }
        "type" => Cmd::Type(rest.to_string()),
        "shot" if !rest.is_empty() => Cmd::Shot(PathBuf::from(rest)),
        "lang" => Cmd::Lang(rest.to_ascii_lowercase()),
        "theme" => Cmd::Theme(rest.to_ascii_lowercase()),
        "colors" => Cmd::Colors(rest.to_ascii_lowercase()),
        "scan" => Cmd::Scan((!rest.is_empty()).then(|| rest.to_string())),
        "stop" => Cmd::Stop,
        "select" if rest.eq_ignore_ascii_case("none") => Cmd::Select(None),
        "select" if !rest.is_empty() => Cmd::Select(Some(rest.to_string())),
        "filter" => Cmd::Filter(rest.to_string()),
        "chip" if matches!(rest, "all" | "online" | "new" | "offline") => {
            Cmd::Chip(rest.to_string())
        }
        "zoom" if rest.eq_ignore_ascii_case("out") => Cmd::Zoom(None),
        "zoom" => Cmd::Zoom(Some(
            rest.parse()
                .map_err(|e| format!("bad block number {rest}: {e}"))?,
        )),
        "export" if !rest.is_empty() => Cmd::Export(PathBuf::from(rest)),
        "panel" => {
            let (which, state) = rest
                .split_once(char::is_whitespace)
                .ok_or("panel needs left|table and on|off")?;
            let which = which.to_ascii_lowercase();
            if !matches!(which.as_str(), "left" | "table") {
                return Err(format!("unknown panel {which}"));
            }
            let on = match state.trim().to_ascii_lowercase().as_str() {
                "on" | "show" => true,
                "off" | "hide" => false,
                other => return Err(format!("panel: on or off, not {other}")),
            };
            Cmd::Panel(which, on)
        }
        "log" if !rest.is_empty() => Cmd::Log(PathBuf::from(rest)),
        "set" => {
            let (k, v) = rest
                .split_once(char::is_whitespace)
                .ok_or("set needs a key and a value")?;
            Cmd::Set(k.to_ascii_lowercase(), v.trim().to_string())
        }
        "synth" => {
            let range = args.next().ok_or("synth needs a range and a host count")?;
            let n = args
                .next()
                .ok_or("synth needs a host count")?
                .parse::<u32>()
                .map_err(|e| format!("bad host count: {e}"))?;
            Cmd::Synth(range.to_string(), n)
        }
        "idle" => {
            // Finite and within a script's lifetime (the window's wake-up
            // is a `Duration`, which an infinite or negative time is not).
            let s = f("seconds")?;
            if !(0.0..=MAX_RUNTIME as f32).contains(&s) {
                return Err(format!("idle: {s} s is not within 0..{MAX_RUNTIME}"));
            }
            Cmd::Idle(f64::from(s))
        }
        "quit" | "exit" => Cmd::Quit,
        _ => return Err(format!("unknown command: {line}")),
    })
}

/// Real user input that the harness replaces with scripted input.
fn is_user_input(e: &Event) -> bool {
    matches!(
        e,
        Event::PointerMoved(_)
            | Event::MouseMoved(_)
            | Event::PointerButton { .. }
            | Event::PointerGone
            | Event::MouseWheel { .. }
            | Event::Key { .. }
            | Event::Text(_)
            | Event::Copy
            | Event::Cut
            | Event::Paste(_)
            | Event::ModifiersChanged(_)
            | Event::WindowFocused(_)
            | Event::Zoom(_)
            | Event::Touch { .. }
    )
}

impl Harness {
    pub fn parse(script: &str) -> Result<Harness, String> {
        let cmds = script
            .split([';', '\n'])
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|l| parse_cmd(l).map_err(|e| format!("{e} (in `{l}`)")))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Harness {
            cmds,
            idx: 0,
            step: 0,
            wait_until: None,
            shots_pending: Arc::new(AtomicUsize::new(0)),
            awaiting_shots: false,
            shot_wait_since: None,
            out: Vec::new(),
            started: None,
            errors: Vec::new(),
            pointer: None,
            probes: HashMap::new(),
            resolver: None,
            idle_until: None,
        })
    }

    pub fn finished(&self) -> bool {
        self.idx >= self.cmds.len()
    }

    /// Seconds left of a running `idle` window (`now` on the app's clock,
    /// the one [`Self::drive`] gets), or `None` when the harness drives
    /// every frame.
    pub fn idle_left(&self, now: f64) -> Option<f64> {
        self.idle_until.map(|u| (u - now).max(0.0))
    }

    /// Commands for the app, collected by [`Self::drive`] this frame.
    pub fn take_app_cmds(&mut self) -> Vec<AppCmd> {
        std::mem::take(&mut self.out)
    }

    /// Screen point of a pointer target. A probe is resolved once per
    /// command (when its first step runs) and then kept, so a multi-frame
    /// click stays where it started even if the chart moves.
    fn resolve(&mut self, at: &At) -> Option<Pos2> {
        match at {
            At::Point(p) => Some(*p),
            At::Probe(_) if self.step > 0 => self.pointer,
            At::Probe(name) => {
                let p = self
                    .probes
                    .get(name)
                    .copied()
                    .or_else(|| self.resolver.as_ref().and_then(|f| f(name)));
                if p.is_none() {
                    self.errors.push(format!("probe @{name} not available"));
                }
                p
            }
        }
    }

    fn next(&mut self) {
        self.idx += 1;
        self.step = 0;
        self.wait_until = None;
    }

    /// Replaces the frame's user input with scripted input. Call once per
    /// frame from `raw_input_hook`; `now` is the frame time in seconds.
    pub fn drive(&mut self, raw: &mut RawInput, now: f64, scan_done: bool) {
        raw.events.retain(|e| !is_user_input(e));
        raw.focused = true;
        let started = *self.started.get_or_insert(now);
        if now - started > MAX_RUNTIME && !self.finished() {
            self.errors.push(format!("script exceeded {MAX_RUNTIME} s"));
            self.out.push(AppCmd::Quit);
            self.idx = self.cmds.len();
            return;
        }
        if self.awaiting_shots {
            let since = *self.shot_wait_since.get_or_insert(now);
            if self.shots_pending.load(Ordering::Acquire) > 0 && now - since < SHOT_TIMEOUT {
                return;
            }
            if now - since >= SHOT_TIMEOUT {
                self.errors
                    .push(format!("screenshot not delivered within {SHOT_TIMEOUT} s"));
            }
            self.awaiting_shots = false;
            self.shot_wait_since = None;
        }
        // Run commands until one needs to wait for the next frame.
        let queued = self.out.len();
        while let Some(cmd) = self.cmds.get(self.idx).cloned() {
            // A probe resolves against the last frame's layout: after an
            // app command of this frame (filter, chip, select, ...) that
            // layout is stale, so the pointer command waits one frame.
            if self.out.len() > queued
                && self.step == 0
                && matches!(
                    &cmd,
                    Cmd::Move(At::Probe(_))
                        | Cmd::Click(At::Probe(_), _)
                        | Cmd::DblClick(At::Probe(_))
                )
            {
                return;
            }
            match cmd {
                Cmd::Wait(s) => {
                    let until = *self.wait_until.get_or_insert(now + s);
                    if now < until {
                        return;
                    }
                    self.next();
                }
                Cmd::Idle(s) => match self.idle_until {
                    None => {
                        self.idle_until = Some(now + s);
                        self.out.push(AppCmd::IdleStart);
                        return;
                    }
                    Some(until) if now < until => return,
                    Some(_) => {
                        self.idle_until = None;
                        self.out.push(AppCmd::IdleEnd(s));
                        self.next();
                        return;
                    }
                },
                Cmd::WaitScan(t) => {
                    let until = *self.wait_until.get_or_insert(now + t);
                    if !scan_done && now < until {
                        return;
                    }
                    self.next();
                }
                Cmd::Move(at) => {
                    let Some(p) = self.resolve(&at) else {
                        self.next();
                        continue;
                    };
                    raw.events.push(Event::PointerMoved(p));
                    self.pointer = Some(p);
                    self.next();
                    return;
                }
                Cmd::Click(at, button) => {
                    let Some(p) = self.resolve(&at) else {
                        self.next();
                        continue;
                    };
                    let pressed = self.step == 0;
                    if pressed {
                        raw.events.push(Event::PointerMoved(p));
                        self.pointer = Some(p);
                    }
                    raw.events.push(Event::PointerButton {
                        pos: p,
                        button,
                        pressed,
                        modifiers: Modifiers::NONE,
                    });
                    if pressed {
                        self.step = 1;
                    } else {
                        self.next();
                    }
                    return;
                }
                Cmd::DblClick(at) => {
                    let Some(p) = self.resolve(&at) else {
                        self.next();
                        continue;
                    };
                    if self.step == 0 {
                        raw.events.push(Event::PointerMoved(p));
                        self.pointer = Some(p);
                    }
                    raw.events.push(Event::PointerButton {
                        pos: p,
                        button: PointerButton::Primary,
                        pressed: self.step.is_multiple_of(2),
                        modifiers: Modifiers::NONE,
                    });
                    self.step += 1;
                    if self.step == 4 {
                        self.next();
                    }
                    return;
                }
                Cmd::Scroll(dy) => {
                    raw.events.push(Event::MouseWheel {
                        unit: MouseWheelUnit::Point,
                        delta: vec2(0.0, dy),
                        phase: TouchPhase::Move,
                        source: MouseWheelSource::Wheel,
                        modifiers: Modifiers::NONE,
                    });
                    self.next();
                    return;
                }
                Cmd::Key(key, m) => {
                    let pressed = self.step == 0;
                    if pressed && m != Modifiers::NONE {
                        raw.events.push(Event::ModifiersChanged(m));
                    }
                    // winit turns Ctrl+C/X into clipboard events; mirror it.
                    if pressed && m.command && !m.shift && !m.alt {
                        match key {
                            Key::C => raw.events.push(Event::Copy),
                            Key::X => raw.events.push(Event::Cut),
                            _ => {}
                        }
                    }
                    raw.events.push(Event::Key {
                        key,
                        physical_key: Some(key),
                        pressed,
                        repeat: false,
                        modifiers: m,
                    });
                    if pressed {
                        self.step = 1;
                    } else {
                        if m != Modifiers::NONE {
                            raw.events.push(Event::ModifiersChanged(Modifiers::NONE));
                        }
                        self.next();
                    }
                    return;
                }
                Cmd::Type(text) => {
                    raw.events.push(Event::Text(text));
                    self.next();
                    return;
                }
                Cmd::Size(v) => {
                    self.out.push(AppCmd::Resize(v));
                    self.next();
                }
                Cmd::Shot(p) => {
                    self.shots_pending.fetch_add(1, Ordering::AcqRel);
                    self.out.push(AppCmd::Shot(p));
                    self.awaiting_shots = true;
                    self.next();
                    return;
                }
                Cmd::Lang(s) => {
                    self.out.push(AppCmd::Lang(s));
                    self.next();
                }
                Cmd::Theme(s) => {
                    self.out.push(AppCmd::Theme(s));
                    self.next();
                }
                Cmd::Colors(s) => {
                    self.out.push(AppCmd::Colors(s));
                    self.next();
                }
                Cmd::Set(k, v) => {
                    self.out.push(AppCmd::Set(k, v));
                    self.next();
                }
                Cmd::Panel(p, on) => {
                    self.out.push(AppCmd::Panel(p, on));
                    self.next();
                }
                Cmd::Filter(t) => {
                    self.out.push(AppCmd::Filter(t));
                    self.next();
                }
                Cmd::Chip(c) => {
                    self.out.push(AppCmd::Chip(c));
                    self.next();
                }
                // One per frame, like the clicks they stand for.
                Cmd::Scan(r) => {
                    self.out.push(AppCmd::Scan(r));
                    self.next();
                    return;
                }
                Cmd::Stop => {
                    self.out.push(AppCmd::Stop);
                    self.next();
                    return;
                }
                Cmd::Select(ip) => {
                    self.out.push(AppCmd::Select(ip));
                    self.next();
                    return;
                }
                Cmd::Zoom(b) => {
                    self.out.push(AppCmd::Zoom(b));
                    self.next();
                    return;
                }
                Cmd::Export(p) => {
                    self.out.push(AppCmd::Export(p));
                    self.next();
                    return;
                }
                Cmd::Log(p) => {
                    self.out.push(AppCmd::Log(p));
                    self.next();
                    return;
                }
                Cmd::Synth(r, n) => {
                    self.out.push(AppCmd::Synth(r, n));
                    self.next();
                    return;
                }
                Cmd::Quit => {
                    self.out.push(AppCmd::Quit);
                    self.idx = self.cmds.len();
                    return;
                }
            }
        }
    }
}

/// Saves a screenshot as PNG (RGBA8). Runs on the caller's thread.
pub fn save_png(path: &std::path::Path, img: &eframe::egui::ColorImage) -> std::io::Result<()> {
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        std::fs::create_dir_all(dir)?;
    }
    let file = std::fs::File::create(path)?;
    let w = std::io::BufWriter::new(file);
    let mut enc = png::Encoder::new(w, img.size[0] as u32, img.size[1] as u32);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.set_compression(png::Compression::Fast);
    let mut writer = enc.write_header().map_err(std::io::Error::other)?;
    let mut data = Vec::with_capacity(img.pixels.len() * 4);
    for px in &img.pixels {
        // Screenshots are opaque; unmultiply defensively anyway.
        let [r, g, b, a] = px.to_srgba_unmultiplied();
        data.extend_from_slice(&[r, g, b, a]);
    }
    writer
        .write_image_data(&data)
        .map_err(std::io::Error::other)?;
    writer.finish().map_err(std::io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synth_and_idle() {
        let h = Harness::parse("synth 10.0.0.0/16 4000; idle 2.5").unwrap();
        assert_eq!(h.cmds[0], Cmd::Synth("10.0.0.0/16".into(), 4000));
        assert_eq!(h.cmds[1], Cmd::Idle(2.5));
        // An idle time that is not a duration is a parse error, not a
        // panic when the window's wake-up is scheduled.
        for bad in [
            "idle inf",
            "idle NaN",
            "idle -1",
            "idle 1e39",
            "idle 100000",
        ] {
            assert!(Harness::parse(bad).is_err(), "{bad}");
        }
        assert!(Harness::parse("synth 10.0.0.0/16").is_err());
        assert!(Harness::parse("synth 10.0.0.0/16 many").is_err());
        assert!(Harness::parse("idle").is_err());
    }

    /// `idle` stops the continuous repaint for its window, then reports.
    #[test]
    fn idle_window_starts_and_ends() {
        let mut h = Harness::parse("idle 2; quit").unwrap();
        let mut raw = RawInput::default();
        h.drive(&mut raw, 10.0, true);
        assert_eq!(h.take_app_cmds(), vec![AppCmd::IdleStart]);
        assert_eq!(h.idle_left(10.5), Some(1.5));
        h.drive(&mut raw, 11.0, true);
        assert!(h.take_app_cmds().is_empty());
        h.drive(&mut raw, 12.1, true);
        assert_eq!(h.take_app_cmds(), vec![AppCmd::IdleEnd(2.0)]);
        assert_eq!(h.idle_left(12.1), None);
        h.drive(&mut raw, 12.2, true);
        assert_eq!(h.take_app_cmds(), vec![AppCmd::Quit]);
    }

    #[test]
    fn parses_commands() {
        let h = Harness::parse(
            "wait 1.5; size 1024 700; click 10 20 right; key F5; key c ctrl; type hello world; \
             shot C:\\tmp\\a b.png; scan; scan 192.168.77.0/24; stop; quit",
        )
        .unwrap();
        assert_eq!(h.cmds.len(), 11);
        assert_eq!(
            h.cmds[2],
            Cmd::Click(At::Point(pos2(10.0, 20.0)), PointerButton::Secondary)
        );
        assert_eq!(h.cmds[5], Cmd::Type("hello world".into()));
        assert_eq!(h.cmds[6], Cmd::Shot(PathBuf::from("C:\\tmp\\a b.png")));
        assert_eq!(h.cmds[7], Cmd::Scan(None));
        assert_eq!(h.cmds[8], Cmd::Scan(Some("192.168.77.0/24".into())));
        assert_eq!(h.cmds[9], Cmd::Stop);
        let h = Harness::parse(
            "click @host:192.168.77.1 right; move @row:192.168.77.10; dblclick @btn:ok; \
             click @slot:12; move @block:3; click @center",
        )
        .unwrap();
        assert_eq!(
            h.cmds[0],
            Cmd::Click(
                At::Probe("host:192.168.77.1".into()),
                PointerButton::Secondary
            )
        );
        assert_eq!(h.cmds[1], Cmd::Move(At::Probe("row:192.168.77.10".into())));
        assert_eq!(h.cmds[2], Cmd::DblClick(At::Probe("btn:ok".into())));
        assert_eq!(
            h.cmds[3],
            Cmd::Click(At::Probe("slot:12".into()), PointerButton::Primary)
        );
        // The button may also come before the target.
        let h = Harness::parse("click right @row:192.168.77.1; click middle 5 6").unwrap();
        assert_eq!(
            h.cmds[0],
            Cmd::Click(
                At::Probe("row:192.168.77.1".into()),
                PointerButton::Secondary
            )
        );
        assert_eq!(
            h.cmds[1],
            Cmd::Click(At::Point(pos2(5.0, 6.0)), PointerButton::Middle)
        );
        assert!(Harness::parse("click right").is_err());
        let h = Harness::parse(
            "select 192.168.77.10; select none; filter cam; filter; chip new; zoom 2; zoom out; \
             export a.csv; panel table off; panel left on; set ports 22,80; set sort ip desc; \
             colors state; log C:\\x\\s.json",
        )
        .unwrap();
        assert_eq!(
            h.cmds,
            vec![
                Cmd::Select(Some("192.168.77.10".into())),
                Cmd::Select(None),
                Cmd::Filter("cam".into()),
                Cmd::Filter(String::new()),
                Cmd::Chip("new".into()),
                Cmd::Zoom(Some(2)),
                Cmd::Zoom(None),
                Cmd::Export(PathBuf::from("a.csv")),
                Cmd::Panel("table".into(), false),
                Cmd::Panel("left".into(), true),
                Cmd::Set("ports".into(), "22,80".into()),
                Cmd::Set("sort".into(), "ip desc".into()),
                Cmd::Colors("state".into()),
                Cmd::Log(PathBuf::from("C:\\x\\s.json")),
            ]
        );
        for bad in [
            "bogus 1",
            "key NoSuchKey",
            "zoom x",
            "panel middle on",
            "panel table maybe",
            "chip some",
            "click 1 2 back",
            "set ports",
        ] {
            assert!(Harness::parse(bad).is_err(), "{bad}");
        }
    }

    /// Probes the app did not publish come from the resolver; unknown
    /// ones are reported and skipped.
    #[test]
    fn probes_fall_back_to_the_resolver() {
        let mut h = Harness::parse("click @slot:5; click @btn:none; quit").unwrap();
        h.resolver = Some(Box::new(|name: &str| {
            (name == "slot:5").then_some(pos2(50.0, 60.0))
        }));
        let mut raw = RawInput::default();
        h.drive(&mut raw, 0.0, true);
        assert!(raw.events.iter().any(|e| matches!(
            e,
            Event::PointerButton { pos, pressed: true, .. } if *pos == pos2(50.0, 60.0)
        )));
        for t in 1..6 {
            let mut raw = RawInput::default();
            h.drive(&mut raw, f64::from(t) * 0.1, true);
        }
        assert!(h.finished());
        assert_eq!(h.errors, vec!["probe @btn:none not available".to_string()]);
        assert!(h.take_app_cmds().contains(&AppCmd::Quit));
    }
}

#[cfg(test)]
mod probe_tests {
    use super::*;

    #[test]
    fn ui_probes_record_only_when_enabled() {
        let ctx = Context::default();
        let r = Rect::from_min_size(pos2(1.0, 2.0), vec2(3.0, 4.0));
        probe(&ctx, "menu-ping", r);
        assert!(take_probes(&ctx).is_empty());
        enable_probes(&ctx);
        probe(&ctx, "menu-ping", r);
        assert_eq!(take_probes(&ctx), vec![("menu-ping".to_string(), r)]);
        assert!(take_probes(&ctx).is_empty(), "taken once");
    }

    /// A probe after an app command waits for the frame that applied it.
    #[test]
    fn probes_after_an_app_command_wait_a_frame() {
        let mut h = Harness::parse("filter cam; click @row:192.168.77.9").unwrap();
        h.probes.insert("row:192.168.77.9".into(), pos2(5.0, 5.0));
        let mut raw = RawInput::default();
        h.drive(&mut raw, 0.0, true);
        assert_eq!(h.take_app_cmds(), vec![AppCmd::Filter("cam".into())]);
        assert!(raw.events.is_empty(), "clicked on the old layout");
        let mut raw = RawInput::default();
        h.drive(&mut raw, 0.1, true);
        assert!(
            raw.events
                .iter()
                .any(|e| matches!(e, Event::PointerButton { pressed: true, .. }))
        );
    }
}
