//! User settings, persisted by eframe (`persistence` feature, app id
//! "LanRing": `%APPDATA%\LanRing\data\app.ron`; scripted runs use
//! `%TEMP%\lanring-dev\script-state.ron`, see `main.rs`).
//!
//! RingScan's pattern: everything is `#[serde(default)]`, so settings
//! written by an older or newer build load without errors (unknown fields
//! are ignored, missing ones get their defaults); [`Settings::migrate`]
//! runs the one-time changes a file's `version` (0 when missing) still
//! needs, and [`Settings::sanitize`] clamps whatever an edited or old file
//! may hold. History:
//!
//! * 1: the first released layout. A file without a version predates it
//!   (development builds) and gets the default column set once, so the
//!   "First seen" column starts hidden.
//! * 2: `ring_layout` (Compact | Uniform). Files before it have no such
//!   field and get the default, Compact: the uniform ring of M3 left a
//!   /24's hosts thin strokes, and nobody chose it on purpose.
//!
//! The exclude list is kept as the text the user typed. It is parsed when
//! a scan starts; a list that does not parse stops the scan (with a
//! toast) instead of silently scanning without it.

use lanring_core::Lang;
use lanring_core::ports::{DEFAULT_PORTS, MAX_PORTS};
use lanring_engine::{ExcludeList, ScanOptions};
use serde::{Deserialize, Serialize};

/// Storage key for [`Settings`].
pub const KEY: &str = "lanring.settings";

/// Current settings version (see the module docs).
pub const VERSION: u32 = 2;

/// ICMP and TCP timeouts the settings allow (SPEC.md §4.5).
pub const TIMEOUT_RANGE: std::ops::RangeInclusive<u32> = 200..=2000;
/// Sweep windows the settings allow (the CLI's `--sweep` range).
pub const SWEEP_RANGE: std::ops::RangeInclusive<u32> = 500..=10_000;
/// Longest exclude list text kept.
pub const MAX_EXCLUDE_CHARS: usize = 4096;
/// Widths the left panel may have.
pub const LEFT_WIDTH: std::ops::RangeInclusive<f32> = 200.0..=360.0;
/// Widths the host table may have. SPEC.md §4.1 says 420 at least; at the
/// minimum window (820 pt) that left the ring about 100 pt, so the table
/// may narrow to 360 there (the window then caps it at 45 % of its width).
pub const TABLE_WIDTH: std::ops::RangeInclusive<f32> = 360.0..=1200.0;

/// `version` of a file written before the field existed.
fn version_zero() -> u32 {
    0
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum LangPref {
    /// Follow the Windows display language.
    #[default]
    Auto,
    Uk,
    En,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemePref {
    /// Follow the Windows app theme.
    #[default]
    System,
    Light,
    Dark,
}

/// What the ring's main band shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ColorMode {
    /// One hue per device kind.
    #[default]
    Type,
    /// Online / new / unconfirmed / offline.
    State,
}

/// How the ring spaces the addresses of a block (`ring/layout.rs`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RingLayout {
    /// Hosts get room, runs of empty addresses shrink to thin gaps (the
    /// address order stays).
    #[default]
    Compact,
    /// Every address the same angle (1.4° on a /24).
    Uniform,
}

/// A column of the host table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Column {
    /// State dot, kind icon, "New" pill.
    State,
    Ip,
    Name,
    /// The user's name for the device (inline edit, F2).
    Custom,
    Mac,
    Vendor,
    Latency,
    Services,
    FirstSeen,
    LastSeen,
}

impl Column {
    /// Every column, in table order.
    pub const ALL: [Column; 10] = [
        Column::State,
        Column::Ip,
        Column::Name,
        Column::Custom,
        Column::Mac,
        Column::Vendor,
        Column::Latency,
        Column::Services,
        Column::FirstSeen,
        Column::LastSeen,
    ];

    /// The harness / log name (`ip`, `first-seen`, …).
    pub fn key(self) -> &'static str {
        match self {
            Column::State => "state",
            Column::Ip => "ip",
            Column::Name => "name",
            Column::Custom => "custom",
            Column::Mac => "mac",
            Column::Vendor => "vendor",
            Column::Latency => "latency",
            Column::Services => "services",
            Column::FirstSeen => "first-seen",
            Column::LastSeen => "last-seen",
        }
    }

    /// The column with a harness name.
    pub fn from_key(key: &str) -> Option<Column> {
        Column::ALL.into_iter().find(|c| c.key() == key)
    }

    /// Columns that cannot be hidden.
    pub fn required(self) -> bool {
        matches!(self, Column::Ip)
    }
}

/// The columns hidden by default.
fn default_hidden() -> Vec<Column> {
    vec![Column::FirstSeen]
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Settings version: missing (0) in old files, [`VERSION`] in new ones
    /// (struct-level `serde(default)` would give the current one).
    #[serde(default = "version_zero")]
    pub version: u32,
    pub language: LangPref,
    pub theme: ThemePref,
    /// TCP ports probed on every host found.
    pub ports: Vec<u16>,
    /// Probe the ports as part of every scan (off: discovery and names
    /// only).
    pub probe_ports: bool,
    /// NBSTAT, mDNS, SSDP and DNS PTR names.
    pub names: bool,
    /// Allow PTR queries to DNS servers that are not on the LAN.
    pub allow_public_dns: bool,
    /// ICMP echo timeout.
    pub icmp_timeout_ms: u32,
    /// TCP connect timeout; `None` = automatic (400 ms on-link, 800 ms
    /// routed).
    pub tcp_timeout_ms: Option<u32>,
    /// When a batch's alive set is published.
    pub sweep_ms: u32,
    /// Slower, quieter sweeps.
    pub gentle: bool,
    /// Show remembered devices that did not answer.
    pub show_offline: bool,
    /// Mark devices that were not seen before as new.
    pub flag_new: bool,
    /// Scan the current network when the app starts (never a range that is
    /// not private, never in `--demo` or scripted runs).
    pub scan_on_start: bool,
    /// Hosts that get nothing at all: IPs, ranges, CIDRs, MACs, as typed.
    pub exclude: String,
    pub color_mode: ColorMode,
    /// How the ring spaces the addresses (see [`RingLayout`]).
    pub ring_layout: RingLayout,
    pub left_panel: bool,
    /// The host table.
    pub right_panel: bool,
    /// Width of the left panel (points).
    pub left_width: f32,
    /// Width of the host table (points).
    pub table_width: f32,
    /// Columns hidden through the header's context menu.
    pub hidden_columns: Vec<Column>,
    pub sort: Column,
    pub sort_ascending: bool,
    /// The adapter picked in the toolbar (LUID); `None` = automatic.
    pub adapter: Option<u64>,
    /// The range field's text (empty = the adapter's network).
    pub range: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            version: VERSION,
            language: LangPref::Auto,
            theme: ThemePref::System,
            ports: DEFAULT_PORTS.to_vec(),
            probe_ports: true,
            names: true,
            allow_public_dns: false,
            icmp_timeout_ms: 1000,
            tcp_timeout_ms: None,
            sweep_ms: 2000,
            gentle: false,
            show_offline: true,
            flag_new: true,
            scan_on_start: true,
            exclude: String::new(),
            color_mode: ColorMode::Type,
            ring_layout: RingLayout::Compact,
            left_panel: true,
            right_panel: true,
            left_width: 232.0,
            table_width: 600.0,
            hidden_columns: default_hidden(),
            sort: Column::Ip,
            sort_ascending: true,
            adapter: None,
            range: String::new(),
        }
    }
}

impl Settings {
    /// One-time changes for settings loaded from an older file; call once
    /// after loading (see the module docs).
    pub fn migrate(&mut self) {
        if self.version < 1 {
            self.hidden_columns = default_hidden();
        }
        if self.version < 2 {
            // No `ring_layout` in the file: serde gave the default.
            self.ring_layout = RingLayout::Compact;
        }
        // A newer build's file keeps its version (its migrations ran).
        self.version = self.version.max(VERSION);
    }

    /// Clamps values that may come from an edited or old settings file.
    pub fn sanitize(&mut self) {
        fn t(v: u32) -> u32 {
            v.clamp(*TIMEOUT_RANGE.start(), *TIMEOUT_RANGE.end())
        }
        self.icmp_timeout_ms = t(self.icmp_timeout_ms);
        self.tcp_timeout_ms = self.tcp_timeout_ms.map(t);
        self.sweep_ms = self
            .sweep_ms
            .clamp(*SWEEP_RANGE.start(), *SWEEP_RANGE.end());
        self.ports.retain(|&p| p != 0);
        self.ports.sort_unstable();
        self.ports.dedup();
        self.ports.truncate(MAX_PORTS);
        if self.ports.is_empty() {
            // The popup never leaves the list empty; a file may.
            self.ports = DEFAULT_PORTS.to_vec();
        }
        if self.exclude.chars().count() > MAX_EXCLUDE_CHARS {
            self.exclude = self.exclude.chars().take(MAX_EXCLUDE_CHARS).collect();
        }
        let w = |v: f32, r: &std::ops::RangeInclusive<f32>, d: f32| {
            if v.is_finite() {
                v.clamp(*r.start(), *r.end())
            } else {
                d
            }
        };
        self.left_width = w(self.left_width, &LEFT_WIDTH, 232.0);
        self.table_width = w(self.table_width, &TABLE_WIDTH, 600.0);
        self.hidden_columns.retain(|c| !c.required());
        self.hidden_columns.sort_by_key(|c| *c as u8);
        self.hidden_columns.dedup();
        if self.hidden_columns.contains(&self.sort) {
            self.sort = Column::Ip;
        }
        if self.range.chars().count() > 64 {
            self.range = self.range.chars().take(64).collect();
        }
    }

    /// The UI language: the explicit choice, or the OS language for Auto.
    pub fn lang(&self, os_ukrainian: bool) -> Lang {
        match self.language {
            LangPref::Uk => Lang::Uk,
            LangPref::En => Lang::En,
            LangPref::Auto if os_ukrainian => Lang::Uk,
            LangPref::Auto => Lang::En,
        }
    }

    /// Whether a column is shown.
    pub fn column_visible(&self, c: Column) -> bool {
        !self.hidden_columns.contains(&c)
    }

    /// Shows or hides a column (the IP column always shows).
    pub fn set_column(&mut self, c: Column, visible: bool) {
        if visible {
            self.hidden_columns.retain(|&h| h != c);
        } else if !c.required() && !self.hidden_columns.contains(&c) {
            self.hidden_columns.push(c);
        }
        self.sanitize();
    }

    /// The exclude list, parsed (an error names the first bad entry).
    pub fn exclude_list(&self) -> Result<ExcludeList, String> {
        self.exclude.parse()
    }

    /// The scan options these settings stand for (the exclude list must
    /// parse: see [`Settings::exclude_list`]).
    pub fn scan_options(&self) -> Result<ScanOptions, String> {
        Ok(ScanOptions {
            ports: if self.probe_ports {
                self.ports.clone()
            } else {
                Vec::new()
            },
            names: self.names,
            dns: self.names,
            allow_public_dns: self.allow_public_dns,
            http: self.probe_ports,
            icmp_timeout_ms: self.icmp_timeout_ms,
            tcp_timeout_ms: self.tcp_timeout_ms,
            sweep_ms: self.sweep_ms,
            exclude: self.exclude_list()?,
            gentle: self.gentle,
            ..ScanOptions::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(json: &str) -> Settings {
        let mut s: Settings = serde_json::from_str(json).expect("settings");
        s.migrate();
        s.sanitize();
        s
    }

    #[test]
    fn defaults_follow_the_spec() {
        let s = Settings::default();
        assert_eq!(s.version, VERSION);
        assert_eq!(s.ports, DEFAULT_PORTS.to_vec());
        assert!(s.show_offline && s.flag_new && s.probe_ports && s.names);
        assert!(!s.allow_public_dns && !s.gentle);
        assert_eq!(
            (s.icmp_timeout_ms, s.tcp_timeout_ms, s.sweep_ms),
            (1000, None, 2000)
        );
        assert!(!s.column_visible(Column::FirstSeen));
        assert!(s.column_visible(Column::LastSeen));
        assert_eq!((s.sort, s.sort_ascending), (Column::Ip, true));
        assert_eq!((s.left_width, s.table_width), (232.0, 600.0));
        let o = s.scan_options().unwrap();
        assert_eq!(o.ports.len(), 20);
        assert!(o.http && o.names && o.dns && o.exclude.is_empty());
    }

    #[test]
    fn old_files_get_the_default_columns_once() {
        // A development build's file (no version) that showed everything.
        let mut s = load(r#"{"hidden_columns": [], "gentle": true}"#);
        assert_eq!(s.version, VERSION);
        assert_eq!(s.hidden_columns, vec![Column::FirstSeen]);
        assert!(s.gentle);
        // Shown again by the user and saved: stays shown.
        s.set_column(Column::FirstSeen, true);
        let saved = serde_json::to_string(&s).unwrap();
        assert!(load(&saved).column_visible(Column::FirstSeen));
        // An empty file gets all defaults; a newer file keeps its version.
        assert_eq!(load("{}").version, VERSION);
        let s = load(r#"{"version": 7, "hidden_columns": ["Mac"]}"#);
        assert_eq!(s.version, 7);
        assert_eq!(s.hidden_columns, vec![Column::Mac]);
    }

    #[test]
    fn ring_layout_defaults_to_compact_and_persists() {
        assert_eq!(Settings::default().ring_layout, RingLayout::Compact);
        // A version 1 file has no ring layout: compact.
        let s = load(r#"{"version": 1, "gentle": true}"#);
        assert_eq!((s.ring_layout, s.version), (RingLayout::Compact, VERSION));
        assert!(s.gentle);
        // A chosen uniform layout survives a save and a load.
        let s = Settings {
            ring_layout: RingLayout::Uniform,
            ..Settings::default()
        };
        let saved = serde_json::to_string(&s).unwrap();
        assert_eq!(load(&saved).ring_layout, RingLayout::Uniform);
    }

    #[test]
    fn sanitize_clamps_what_a_file_may_hold() {
        let s = load(
            r#"{"version": 1, "icmp_timeout_ms": 5, "tcp_timeout_ms": 99999, "sweep_ms": 0,
                "ports": [443, 0, 22, 443, 80], "left_width": 5000.0, "table_width": -3.0,
                "hidden_columns": ["Ip", "Mac", "Mac"], "sort": "Mac"}"#,
        );
        assert_eq!(s.icmp_timeout_ms, 200);
        assert_eq!(s.tcp_timeout_ms, Some(2000));
        assert_eq!(s.sweep_ms, 500);
        assert_eq!(s.ports, vec![22, 80, 443]);
        assert_eq!((s.left_width, s.table_width), (360.0, 360.0));
        // The IP column cannot be hidden; the sort column must show.
        assert_eq!(s.hidden_columns, vec![Column::Mac]);
        assert_eq!(s.sort, Column::Ip);
        let mut s = Settings {
            table_width: f32::NAN,
            ..Settings::default()
        };
        s.sanitize();
        assert_eq!(s.table_width, 600.0);
        let mut s = Settings {
            ports: (1..=3000).collect(),
            exclude: "1".repeat(9000),
            ..Settings::default()
        };
        s.sanitize();
        assert_eq!(s.ports.len(), MAX_PORTS);
        assert_eq!(s.exclude.len(), MAX_EXCLUDE_CHARS);
        // An empty (or all-zero) port list is the default list again.
        let s = load(r#"{"version": 1, "ports": [0, 0]}"#);
        assert_eq!(s.ports, DEFAULT_PORTS.to_vec());
        // Garbage in one field resets the file to the defaults rather
        // than failing the start (eframe::get_value gives None).
        assert!(serde_json::from_str::<Settings>(r#"{"sort": "Nope"}"#).is_err());
    }

    #[test]
    fn a_bad_exclude_list_stops_the_scan_options() {
        let mut s = Settings {
            exclude: "192.168.77.251, 10.0.0.0/24 aa:bb:cc:dd:ee:ff".into(),
            ..Settings::default()
        };
        let o = s.scan_options().unwrap();
        assert!(o.exclude.contains_ip("192.168.77.251".parse().unwrap()));
        assert_eq!(o.exclude.macs.len(), 1);
        s.exclude = "192.168.77.251, printer".into();
        let e = s.scan_options().unwrap_err();
        assert!(e.contains("printer"), "{e}");
        // Ports off: no ports and no titles.
        s.exclude.clear();
        s.probe_ports = false;
        let o = s.scan_options().unwrap();
        assert!(o.ports.is_empty() && !o.http);
    }

    #[test]
    fn columns_by_key() {
        for c in Column::ALL {
            assert_eq!(Column::from_key(c.key()), Some(c));
        }
        assert_eq!(Column::from_key("nope"), None);
        let mut s = Settings::default();
        s.set_column(Column::Ip, false);
        assert!(s.column_visible(Column::Ip));
        s.set_column(Column::Vendor, false);
        assert!(!s.column_visible(Column::Vendor));
    }
}
