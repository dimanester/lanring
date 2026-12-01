//! CSV and JSON export (SPEC.md §1.1, §6).
//!
//! Both formats take the scan's hosts as [`ExportHost`] rows: the
//! [`Host`] plus what the host does not know itself (MAC vendor, the
//! user's custom name, first / last seen from the known store, "new").
//!
//! * [`to_csv`]: RFC 4180 (CRLF line ends; a cell with a comma, quote, CR
//!   or LF is quoted with inner quotes doubled) under the fixed
//!   [`CSV_HEADER`]. A cell that starts with `=`, `+`, `-`, `@`, TAB or CR
//!   (or a fullwidth `＝ ＋ － ＠`) gets a leading `'` so spreadsheets do
//!   not run it as a formula. So does every `;`-separated part of a cell
//!   (M5 audit): Excel in a locale whose list separator is `;` (Ukrainian,
//!   most of Europe) splits a comma CSV at `;` only and ignores quotes
//!   that do not open a field, so `name;=cmd` would put `=cmd` in a cell
//!   of its own. Lists
//!   are joined with `;` (`22;80;443`); times are ISO 8601 UTC.
//! * [`to_json`]: `schema: 1` with the stable keys of SPEC §6 (plus
//!   `cancelled`, `names.workgroup`, `mdns_services`, `self`, `gateway`
//!   and `shared_mac`); times are unix seconds; absent values are `null`.
//!   Keys keep their documented order.

use std::borrow::Cow;
use std::net::Ipv4Addr;

use serde::Serialize;

use crate::format::utc_iso;
use crate::host::{Host, NameSource, UpnpInfo};
use crate::ports::service_name;

/// The JSON schema version.
pub const SCHEMA: u32 = 1;

/// The CSV header (fixed; new columns are only ever appended).
pub const CSV_HEADER: &str = "ip,mac,mac_private,vendor,name,name_source,custom_name,nbns,workgroup,mdns,dns,ssdp,\
kind,state,alive_by,rtt_ms,ttl,open_ports,services,http_titles,first_seen,last_seen,new";

/// What a row adds to its [`Host`].
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct HostMeta<'a> {
    /// Short IEEE vendor of the MAC.
    pub vendor: Option<&'a str>,
    /// The user's name for the device.
    pub custom_name: Option<&'a str>,
    /// Unix seconds (known store).
    pub first_seen: Option<i64>,
    /// Unix seconds (known store, or the scan time).
    pub last_seen: Option<i64>,
    /// Not acknowledged yet.
    pub new: bool,
}

/// One exported host.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ExportHost<'a> {
    /// The scan result.
    pub host: &'a Host,
    /// The rest.
    pub meta: HostMeta<'a>,
}

impl<'a> ExportHost<'a> {
    /// A row without vendor, store data or custom name.
    pub fn plain(host: &'a Host) -> ExportHost<'a> {
        ExportHost {
            host,
            meta: HostMeta::default(),
        }
    }
}

/// The scanned network, as in the JSON `network` object.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct NetworkMeta {
    /// Adapter display name.
    pub adapter: String,
    /// Our IPv4 address.
    pub ip: Option<Ipv4Addr>,
    /// Our prefix length.
    pub prefix: Option<u8>,
    /// Default gateway.
    pub gateway: Option<Ipv4Addr>,
    /// DNS servers.
    pub dns: Vec<Ipv4Addr>,
}

/// Everything about the scan besides the hosts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanMeta {
    /// `lanring <version>`.
    pub tool: String,
    /// Unix seconds when the scan started.
    pub started: i64,
    /// Duration.
    pub elapsed_ms: u64,
    /// Stopped by the user (partial results).
    pub cancelled: bool,
    /// The adapter.
    pub network: NetworkMeta,
    /// The scanned range as typed / resolved (`192.168.77.0/24`).
    pub range: String,
    /// `on_link` or `routed`.
    pub link: String,
    /// Note names (`PtrSkippedPublicDns`, …).
    pub notes: Vec<String>,
    /// The adapter's DNS suffix, stripped from PTR names in `name`.
    pub dns_suffix: Option<String>,
}

/// Whether a spreadsheet may read a cell that starts with `c` as a
/// formula. The fullwidth forms count too: some spreadsheet locales (an
/// IME typing "＝") accept them as the start of a formula.
fn formula_start(c: char) -> bool {
    matches!(
        c,
        '=' | '+' | '-' | '@' | '\t' | '\r' | '\u{FF1D}' | '\u{FF0B}' | '\u{FF0D}' | '\u{FF20}'
    )
}

/// Whether a `;` at this point is followed (after spaces and quotes) by
/// a formula start: in a `;`-separator locale that part becomes a cell of
/// its own, and a quote there may open a quoted field.
fn formula_after_semicolon(rest: &str) -> bool {
    rest.trim_start_matches([' ', '"'])
        .chars()
        .next()
        .is_some_and(formula_start)
}

/// Prepares one CSV cell: formula guard (at the start and after every
/// `;`, see the module docs), then RFC 4180 quoting.
pub fn csv_cell(s: &str) -> Cow<'_, str> {
    let guard = s.chars().next().is_some_and(formula_start);
    let guard_parts = s
        .match_indices(';')
        .any(|(i, _)| s.get(i + 1..).is_some_and(formula_after_semicolon));
    let quote = s.contains([',', '"', '\r', '\n']);
    if !guard && !guard_parts && !quote {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 4);
    if quote {
        out.push('"');
    }
    if guard {
        out.push('\'');
    }
    for (i, c) in s.char_indices() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
        if c == ';' && s.get(i + 1..).is_some_and(formula_after_semicolon) {
            out.push('\'');
        }
    }
    if quote {
        out.push('"');
    }
    Cow::Owned(out)
}

/// RTT rounded to 0.01 ms for the exports.
fn round_rtt(ms: f32) -> f64 {
    (f64::from(ms) * 100.0).round() / 100.0
}

fn join<I: IntoIterator<Item = String>>(items: I) -> String {
    items.into_iter().collect::<Vec<_>>().join(";")
}

/// The hosts as CSV (header plus one row per host, CRLF line ends).
pub fn to_csv(hosts: &[ExportHost<'_>], dns_suffix: Option<&str>) -> String {
    let mut out = String::with_capacity(256 + hosts.len() * 200);
    out.push_str(CSV_HEADER);
    out.push_str("\r\n");
    for row in hosts {
        let h = row.host;
        let m = &row.meta;
        let best = h.best_name(m.custom_name, dns_suffix);
        let opt = |s: Option<&str>| s.unwrap_or("").to_string();
        let open: Vec<u16> = h.open_ports().collect();
        let cells: [String; 23] = [
            h.ip.to_string(),
            h.mac.map(|x| x.to_string()).unwrap_or_default(),
            h.mac
                .map(|x| x.is_local_admin().to_string())
                .unwrap_or_default(),
            opt(m.vendor),
            best.as_ref().map(|(n, _)| n.clone()).unwrap_or_default(),
            best.as_ref()
                .map(|(_, s)| s.as_str().to_string())
                .unwrap_or_default(),
            opt(m.custom_name),
            opt(h.names.nbns.as_deref()),
            opt(h.names.nbns_group.as_deref()),
            opt(h.names.mdns.as_deref()),
            opt(h.names.dns.as_deref()),
            opt(h.names.ssdp.as_deref()),
            h.kind.as_str().to_string(),
            h.state.as_str().to_string(),
            h.alive_by.names().join(";"),
            h.rtt_ms
                .map(|r| round_rtt(r).to_string())
                .unwrap_or_default(),
            h.ttl.map(|t| t.to_string()).unwrap_or_default(),
            join(open.iter().map(u16::to_string)),
            join(
                open.iter()
                    .filter_map(|&p| service_name(p))
                    .map(str::to_string),
            ),
            join(
                h.http
                    .iter()
                    .filter_map(|x| x.title.as_ref().map(|t| format!("{}: {t}", x.port))),
            ),
            m.first_seen.map(utc_iso).unwrap_or_default(),
            m.last_seen.map(utc_iso).unwrap_or_default(),
            m.new.to_string(),
        ];
        for (i, c) in cells.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&csv_cell(c));
        }
        out.push_str("\r\n");
    }
    out
}

#[derive(Serialize)]
struct JsonNames<'a> {
    custom: Option<&'a str>,
    nbns: Option<&'a str>,
    workgroup: Option<&'a str>,
    mdns: Option<&'a str>,
    dns: Option<&'a str>,
    ssdp: Option<&'a str>,
}

#[derive(Serialize)]
struct JsonPort {
    port: u16,
    service: Option<&'static str>,
    state: &'static str,
}

#[derive(Serialize)]
struct JsonHttp<'a> {
    port: u16,
    tls: bool,
    status: u16,
    title: Option<&'a str>,
    server: Option<&'a str>,
}

#[derive(Serialize)]
struct JsonHost<'a> {
    ip: Ipv4Addr,
    mac: Option<String>,
    mac_private: Option<bool>,
    vendor: Option<&'a str>,
    name: Option<String>,
    names: JsonNames<'a>,
    kind: &'static str,
    state: &'static str,
    alive_by: Vec<&'static str>,
    rtt_ms: Option<f64>,
    ttl: Option<u8>,
    ports: Vec<JsonPort>,
    http: Vec<JsonHttp<'a>>,
    upnp: Option<&'a UpnpInfo>,
    mdns_services: &'a [String],
    #[serde(rename = "self")]
    is_self: bool,
    gateway: bool,
    shared_mac: bool,
    first_seen: Option<i64>,
    last_seen: Option<i64>,
    new: bool,
}

#[derive(Serialize)]
struct JsonScan<'a> {
    schema: u32,
    tool: &'a str,
    started: i64,
    elapsed_ms: u64,
    cancelled: bool,
    network: &'a NetworkMeta,
    range: &'a str,
    link: &'a str,
    notes: &'a [String],
    hosts: Vec<JsonHost<'a>>,
}

fn json_host<'a>(row: &ExportHost<'a>, dns_suffix: Option<&str>) -> JsonHost<'a> {
    let h = row.host;
    let m = row.meta;
    let custom = m.custom_name.filter(|c| !c.trim().is_empty());
    JsonHost {
        ip: h.ip,
        mac: h.mac.map(|x| x.to_string()),
        mac_private: h.mac.map(|x| x.is_local_admin()),
        vendor: m.vendor,
        name: h.best_name(custom, dns_suffix).map(|(n, _)| n),
        names: JsonNames {
            custom,
            nbns: h.names.get(NameSource::Nbns),
            workgroup: h.names.get(NameSource::NbnsGroup),
            mdns: h.names.get(NameSource::Mdns),
            dns: h.names.get(NameSource::Dns),
            ssdp: h.names.get(NameSource::Ssdp),
        },
        kind: h.kind.as_str(),
        state: h.state.as_str(),
        alive_by: h.alive_by.names(),
        rtt_ms: h.rtt_ms.map(round_rtt),
        ttl: h.ttl,
        ports: h
            .ports
            .iter()
            .map(|p| JsonPort {
                port: p.port,
                service: service_name(p.port),
                state: p.state.as_str(),
            })
            .collect(),
        http: h
            .http
            .iter()
            .map(|x| JsonHttp {
                port: x.port,
                tls: x.tls,
                status: x.status,
                title: x.title.as_deref(),
                server: x.server.as_deref(),
            })
            .collect(),
        upnp: h.upnp.as_ref(),
        mdns_services: &h.mdns_services,
        is_self: h.is_self,
        gateway: h.is_gateway,
        shared_mac: h.shared_mac,
        first_seen: m.first_seen,
        last_seen: m.last_seen,
        new: m.new,
    }
}

/// The scan as pretty-printed JSON (`schema: 1`).
pub fn to_json(meta: &ScanMeta, hosts: &[ExportHost<'_>]) -> String {
    let doc = JsonScan {
        schema: SCHEMA,
        tool: &meta.tool,
        started: meta.started,
        elapsed_ms: meta.elapsed_ms,
        cancelled: meta.cancelled,
        network: &meta.network,
        range: &meta.range,
        link: &meta.link,
        notes: &meta.notes,
        hosts: hosts
            .iter()
            .map(|r| json_host(r, meta.dns_suffix.as_deref()))
            .collect(),
    };
    // Serializing plain structs of strings and numbers cannot fail; an
    // empty object is a safe fallback all the same.
    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| String::from("{}"))
}

/// The default export file name: `lanring-192.168.77.0-24-2026-11-28.csv`
/// for range `192.168.77.0/24`, date `2026-11-28` and extension `csv`.
/// Characters that Windows forbids in file names become `-`.
pub fn file_name(range: &str, date: &str, ext: &str) -> String {
    let clean = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect()
    };
    format!(
        "lanring-{}-{}.{}",
        clean(range.trim()),
        clean(date.trim()),
        clean(ext.trim())
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mac;
    use crate::host::{DeviceKind, HttpInfo, PortState};

    fn sample_hosts() -> Vec<Host> {
        let mut nas = Host::new(Ipv4Addr::new(192, 168, 77, 2));
        nas.merge_neighbor(Some(Mac([0x00, 0x11, 0x32, 0x0A, 0x0B, 0x0C])), true);
        nas.merge_echo(0.734, Some(64));
        nas.merge_name(NameSource::Nbns, "DISKSTATION");
        nas.merge_name(NameSource::NbnsGroup, "WORKGROUP");
        nas.merge_name(NameSource::Dns, "nas.home.lan.");
        nas.merge_port(22, PortState::Open, Some(0.5));
        nas.merge_port(80, PortState::Open, Some(0.6));
        nas.merge_port(23, PortState::Closed, Some(0.4));
        nas.merge_port(5000, PortState::Open, Some(0.7));
        nas.merge_http(HttpInfo {
            port: 5000,
            tls: false,
            status: 200,
            title: Some("Disk \"Station\", home".into()),
            server: Some("nginx".into()),
        });
        nas.merge_mdns_services(["_smb._tcp", "_http._tcp"]);
        nas.kind = DeviceKind::Nas;

        let mut phone = Host::new(Ipv4Addr::new(192, 168, 77, 31));
        phone.merge_neighbor(Some(Mac([0x02, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E])), true);
        phone.merge_name(NameSource::Mdns, "=cmd|' /C calc'!A0.local");
        phone.kind = DeviceKind::Phone;
        vec![nas, phone]
    }

    fn meta() -> ScanMeta {
        ScanMeta {
            tool: "lanring 0.1.0".into(),
            started: 1_795_867_200,
            elapsed_ms: 6400,
            cancelled: false,
            network: NetworkMeta {
                adapter: "Ethernet".into(),
                ip: Some(Ipv4Addr::new(192, 168, 77, 23)),
                prefix: Some(24),
                gateway: Some(Ipv4Addr::new(192, 168, 77, 1)),
                dns: vec![Ipv4Addr::new(192, 168, 77, 1)],
            },
            range: "192.168.77.0/24".into(),
            link: "on_link".into(),
            notes: vec!["NoMulticastReplies".into()],
            dns_suffix: Some("home.lan".into()),
        }
    }

    #[test]
    fn csv_cells() {
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell(""), "");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("line\nbreak"), "\"line\nbreak\"");
        for evil in [
            "=1+1",
            "+1",
            "-1",
            "@SUM(A1)",
            "\tx",
            "\rx",
            "\u{FF1D}1+1",
            "\u{FF0B}1",
            "\u{FF0D}1",
            "\u{FF20}SUM(A1)",
        ] {
            let c = csv_cell(evil);
            assert!(
                c.starts_with('\'') || c.starts_with("\"'"),
                "{evil:?} -> {c:?}"
            );
        }
        assert_eq!(csv_cell("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_cell("\rx"), "\"'\rx\"");
        assert_eq!(csv_cell("a=b"), "a=b");
        // Every `;` part is guarded too (Excel with a `;` list separator
        // splits there and ignores quotes that do not open a field).
        assert_eq!(csv_cell("x;=1+1"), "x;'=1+1");
        assert_eq!(csv_cell("x; @SUM(A1)"), "x;' @SUM(A1)");
        assert_eq!(csv_cell("=a;-b;c"), "'=a;'-b;c");
        assert_eq!(csv_cell("a;\u{FF1D}1"), "a;'\u{FF1D}1");
        assert_eq!(csv_cell("22;80;443"), "22;80;443");
        assert_eq!(csv_cell("80: a;b"), "80: a;b");
        assert_eq!(csv_cell("a;"), "a;");
        assert_eq!(csv_cell("a,b;=c"), "\"a,b;'=c\"");
        // No part of any guarded cell, split at `;`, starts a formula.
        assert_eq!(csv_cell(";\"=1"), "\";'\"\"=1\"");
        for evil in ["x;=1", "x;;+1", "x;  -1", "\"q\";=1", "a;\t=1", "a;\" \"-1"] {
            let c = csv_cell(evil);
            for part in c.split(';').skip(1) {
                let p = part.trim_start_matches([' ', '"']);
                assert!(
                    !p.chars().next().is_some_and(formula_start),
                    "{evil:?} -> {c:?}"
                );
            }
        }
    }

    #[test]
    fn csv_export() {
        let hosts = sample_hosts();
        let rows = [
            ExportHost {
                host: &hosts[0],
                meta: HostMeta {
                    vendor: Some("Synology"),
                    custom_name: Some("Family NAS"),
                    first_seen: Some(1_795_000_000),
                    last_seen: Some(1_795_867_200),
                    new: false,
                },
            },
            ExportHost::plain(&hosts[1]),
        ];
        let csv = to_csv(&rows, Some("home.lan"));
        let lines: Vec<&str> = csv.split("\r\n").collect();
        assert_eq!(lines.len(), 4, "{csv}");
        assert_eq!(lines[0], CSV_HEADER);
        assert_eq!(lines[0].split(',').count(), 23);
        assert_eq!(
            lines[1],
            "192.168.77.2,00:11:32:0A:0B:0C,false,Synology,Family NAS,custom,Family NAS,DISKSTATION,WORKGROUP,,\
nas.home.lan.,,nas,alive,arp;icmp;tcp,0.73,64,22;80;5000,ssh;http;http-5000,\
\"5000: Disk \"\"Station\"\", home\",2026-11-18T11:06:40Z,2026-11-28T12:00:00Z,false"
        );
        assert_eq!(
            lines[2],
            "192.168.77.31,02:1A:2B:3C:4D:5E,true,,'=cmd|' /C calc'!A0,mdns,,,,'=cmd|' /C calc'!A0.local,,,phone,alive,arp,,,,,,,,false"
        );
        assert_eq!(lines[3], "");
    }

    const SNAPSHOT: &str = r##"{
  "schema": 1,
  "tool": "lanring 0.1.0",
  "started": 1795867200,
  "elapsed_ms": 6400,
  "cancelled": false,
  "network": {
    "adapter": "Ethernet",
    "ip": "192.168.77.23",
    "prefix": 24,
    "gateway": "192.168.77.1",
    "dns": [
      "192.168.77.1"
    ]
  },
  "range": "192.168.77.0/24",
  "link": "on_link",
  "notes": [
    "NoMulticastReplies"
  ],
  "hosts": [
    {
      "ip": "192.168.77.2",
      "mac": "00:11:32:0A:0B:0C",
      "mac_private": false,
      "vendor": "Synology",
      "name": "DISKSTATION",
      "names": {
        "custom": null,
        "nbns": "DISKSTATION",
        "workgroup": "WORKGROUP",
        "mdns": null,
        "dns": "nas.home.lan.",
        "ssdp": null
      },
      "kind": "nas",
      "state": "alive",
      "alive_by": [
        "arp",
        "icmp",
        "tcp"
      ],
      "rtt_ms": 0.73,
      "ttl": 64,
      "ports": [
        {
          "port": 22,
          "service": "ssh",
          "state": "open"
        },
        {
          "port": 23,
          "service": "telnet",
          "state": "closed"
        },
        {
          "port": 80,
          "service": "http",
          "state": "open"
        },
        {
          "port": 5000,
          "service": "http-5000",
          "state": "open"
        }
      ],
      "http": [
        {
          "port": 5000,
          "tls": false,
          "status": 200,
          "title": "Disk \"Station\", home",
          "server": "nginx"
        }
      ],
      "upnp": null,
      "mdns_services": [
        "_http._tcp",
        "_smb._tcp"
      ],
      "self": false,
      "gateway": false,
      "shared_mac": false,
      "first_seen": 1795000000,
      "last_seen": 1795867200,
      "new": false
    },
    {
      "ip": "192.168.77.31",
      "mac": "02:1A:2B:3C:4D:5E",
      "mac_private": true,
      "vendor": null,
      "name": "=cmd|' /C calc'!A0",
      "names": {
        "custom": null,
        "nbns": null,
        "workgroup": null,
        "mdns": "=cmd|' /C calc'!A0.local",
        "dns": null,
        "ssdp": null
      },
      "kind": "phone",
      "state": "alive",
      "alive_by": [
        "arp"
      ],
      "rtt_ms": null,
      "ttl": null,
      "ports": [],
      "http": [],
      "upnp": null,
      "mdns_services": [],
      "self": false,
      "gateway": false,
      "shared_mac": false,
      "first_seen": null,
      "last_seen": null,
      "new": true
    }
  ]
}"##;

    #[test]
    fn json_snapshot() {
        let hosts = sample_hosts();
        let rows = [
            ExportHost {
                host: &hosts[0],
                meta: HostMeta {
                    vendor: Some("Synology"),
                    custom_name: None,
                    first_seen: Some(1_795_000_000),
                    last_seen: Some(1_795_867_200),
                    new: false,
                },
            },
            ExportHost {
                host: &hosts[1],
                meta: HostMeta {
                    new: true,
                    ..HostMeta::default()
                },
            },
        ];
        let json = to_json(&meta(), &rows);
        assert_eq!(json, SNAPSHOT, "\n{json}");
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["schema"], 1);
        assert_eq!(v["hosts"][0]["name"], "DISKSTATION");
        assert_eq!(v["hosts"][1]["mac_private"], true);
    }

    #[test]
    fn file_names() {
        assert_eq!(
            file_name("192.168.77.0/24", "2026-11-28", "csv"),
            "lanring-192.168.77.0-24-2026-11-28.csv"
        );
        assert_eq!(
            file_name("198.51.100.1-198.51.100.9", "2026-11-28", "json"),
            "lanring-198.51.100.1-198.51.100.9-2026-11-28.json"
        );
        assert_eq!(file_name("a:b\\c", "d", "e"), "lanring-a-b-c-d.e");
    }
}
