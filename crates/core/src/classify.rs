//! Device kind heuristics (SPEC.md §4.6).
//!
//! [`classify`] looks at the evidence of a [`Host`] in a fixed order and
//! returns the first kind that fits:
//!
//! 1. this computer → `Computer`; the gateway → `Router`;
//! 2. UPnP `deviceType`: InternetGatewayDevice / WANDevice / WLANAccessPoint
//!    → `Router`; MediaRenderer → `Speaker` when the description, name or
//!    vendor says speaker (Sonos, soundbar, HomePod, …), else `Tv`;
//!    Printer → `Printer`; DigitalSecurityCamera → `Camera`; MediaServer on
//!    a NAS vendor → `Nas`;
//! 3. mDNS services: `_ipp`, `_ipps`, `_printer`, `_pdl-datastream`,
//!    `_scanner`, `_uscan` → `Printer`; `_googlecast` → `Tv`; `_airplay`,
//!    `_raop` → the name hint of step 4 when there is one (macOS is an
//!    AirPlay receiver), else `Media` (or `Speaker` for a speaker
//!    name/vendor); `_hap`
//!    → `Iot`; `_smb`, `_afpovertcp` → `Nas` for a NAS vendor or with
//!    port 5000/5001 open, else `Computer`;
//! 4. name hints (an extension of SPEC §4.6): iPad / Galaxy-Tab / tablet
//!    → `Tablet`; then iPhone / Android / Galaxy / Pixel → `Phone`;
//!    MacBook / iMac / Mac-mini / DESKTOP- / LAPTOP- → `Computer`;
//!    `_companion-link` without such a name → `Apple`;
//! 5. open ports: 9100 / 631 → `Printer`; 554 → `Camera`; 62078 →
//!    `Phone`; 548 / 5000 → `Nas`; 3389 / 135 / 445 / 5357 → `Computer`;
//!    only 22 → `Server`;
//! 6. vendor (short IEEE name from the OUI table): Raspberry Pi → `Sbc`;
//!    Espressif / Tuya / Shelly → `Iot`; HP / Hewlett / Brother / Epson /
//!    Canon / Kyocera / Xerox → `Printer`; Sony Interactive / Nintendo →
//!    `Console`; Synology / QNAP → `Nas`; Sonos → `Speaker`; Hikvision /
//!    Dahua / Reolink → `Camera`; Apple → `Apple`;
//! 7. TTL 128 (Windows' default) → `Computer`;
//! 8. otherwise `Unknown`.

use crate::host::{DeviceKind, Host};

/// Case-insensitive substring test (`needle` must be lower-case ASCII).
fn has(hay: &str, needle: &str) -> bool {
    hay.to_ascii_lowercase().contains(needle)
}

fn any_of(hay: &str, needles: &[&str]) -> bool {
    let low = hay.to_ascii_lowercase();
    needles.iter().any(|n| low.contains(n))
}

const SPEAKER_WORDS: &[&str] = &[
    "sonos",
    "speaker",
    "soundbar",
    "homepod",
    "echo",
    "audio",
    "zoneplayer",
];
const NAS_VENDORS: &[&str] = &[
    "synology",
    "qnap",
    "western digital",
    "asustor",
    "terramaster",
    "buffalo",
];

/// All the free text that can say "speaker" (names, UPnP fields, vendor).
fn texts<'a>(host: &'a Host, vendor: Option<&'a str>) -> Vec<&'a str> {
    let mut v: Vec<&str> = Vec::new();
    let n = &host.names;
    v.extend(
        [
            n.nbns.as_deref(),
            n.mdns.as_deref(),
            n.dns.as_deref(),
            n.ssdp.as_deref(),
        ]
        .into_iter()
        .flatten(),
    );
    if let Some(u) = &host.upnp {
        v.extend(
            [
                u.friendly_name.as_deref(),
                u.manufacturer.as_deref(),
                u.model_name.as_deref(),
            ]
            .into_iter()
            .flatten(),
        );
    }
    v.extend(vendor);
    v
}

fn is_speaker(host: &Host, vendor: Option<&str>) -> bool {
    texts(host, vendor).iter().any(|t| any_of(t, SPEAKER_WORDS))
}

fn is_nas_vendor(host: &Host, vendor: Option<&str>) -> bool {
    let upnp_maker = host.upnp.as_ref().and_then(|u| u.manufacturer.as_deref());
    [vendor, upnp_maker]
        .into_iter()
        .flatten()
        .any(|v| any_of(v, NAS_VENDORS))
}

/// A kind from the host names alone (step 4).
fn from_names(host: &Host) -> Option<DeviceKind> {
    let n = &host.names;
    for name in [n.nbns.as_deref(), n.mdns.as_deref(), n.dns.as_deref()]
        .into_iter()
        .flatten()
    {
        let low = name.to_ascii_lowercase();
        if low.contains("ipad") || low.contains("galaxy-tab") || low.contains("tablet") {
            return Some(DeviceKind::Tablet);
        }
        if low.contains("iphone")
            || low.starts_with("android")
            || low.contains("galaxy")
            || low.contains("pixel")
        {
            return Some(DeviceKind::Phone);
        }
        if low.contains("macbook")
            || low.starts_with("imac")
            || low.starts_with("mac-mini")
            || low.starts_with("desktop-")
            || low.starts_with("laptop-")
        {
            return Some(DeviceKind::Computer);
        }
    }
    None
}

/// The device kind of a host (see the module docs for the order).
/// `vendor` is the short IEEE vendor of its MAC, if any.
pub fn classify(host: &Host, vendor: Option<&str>) -> DeviceKind {
    // 1. Flags.
    if host.is_self {
        return DeviceKind::Computer;
    }
    if host.is_gateway {
        return DeviceKind::Router;
    }
    // 2. UPnP device type.
    if let Some(t) = host.upnp.as_ref().and_then(|u| u.device_type.as_deref()) {
        if any_of(
            t,
            &["internetgatewaydevice", "wandevice", "wlanaccesspoint"],
        ) {
            return DeviceKind::Router;
        }
        if has(t, "mediarenderer") {
            return if is_speaker(host, vendor) {
                DeviceKind::Speaker
            } else {
                DeviceKind::Tv
            };
        }
        if has(t, "printer") {
            return DeviceKind::Printer;
        }
        if has(t, "digitalsecuritycamera") {
            return DeviceKind::Camera;
        }
        if has(t, "mediaserver") && is_nas_vendor(host, vendor) {
            return DeviceKind::Nas;
        }
    }
    // 3. mDNS services.
    let svc = |s: &str| host.has_service(s);
    if [
        "_ipp",
        "_ipps",
        "_printer",
        "_pdl-datastream",
        "_scanner",
        "_uscan",
    ]
    .iter()
    .any(|s| svc(s))
    {
        return DeviceKind::Printer;
    }
    if svc("_googlecast") {
        return DeviceKind::Tv;
    }
    if svc("_airplay") || svc("_raop") {
        // Macs (and iPads) are AirPlay receivers too: a computer, phone or
        // tablet name wins over "media" (M4, seen on a real MacBook).
        if let Some(k) = from_names(host) {
            return k;
        }
        return if is_speaker(host, vendor) {
            DeviceKind::Speaker
        } else {
            DeviceKind::Media
        };
    }
    if svc("_hap") {
        return DeviceKind::Iot;
    }
    if svc("_smb") || svc("_afpovertcp") {
        return if is_nas_vendor(host, vendor) || host.has_open(5000) || host.has_open(5001) {
            DeviceKind::Nas
        } else {
            DeviceKind::Computer
        };
    }
    // 4. Names, then the generic Apple companion service.
    if let Some(k) = from_names(host) {
        return k;
    }
    if svc("_companion-link") {
        return DeviceKind::Apple;
    }
    // 5. Ports.
    let open = |p: u16| host.has_open(p);
    if open(9100) || open(631) {
        return DeviceKind::Printer;
    }
    if open(554) {
        return DeviceKind::Camera;
    }
    if open(62078) {
        return DeviceKind::Phone;
    }
    if open(548) || open(5000) {
        return DeviceKind::Nas;
    }
    if open(3389) || open(135) || open(445) || open(5357) {
        return DeviceKind::Computer;
    }
    let mut open_ports = host.open_ports();
    if open_ports.next() == Some(22) && open_ports.next().is_none() {
        return DeviceKind::Server;
    }
    // 6. Vendor.
    if let Some(v) = vendor {
        let low = v.to_ascii_lowercase();
        let k = if low.contains("raspberry") {
            Some(DeviceKind::Sbc)
        } else if ["espressif", "tuya", "shelly", "allterco"]
            .iter()
            .any(|n| low.contains(n))
        {
            Some(DeviceKind::Iot)
        } else if [
            "hewlett",
            "hp inc",
            "brother",
            "seiko epson",
            "epson",
            "canon",
            "kyocera",
            "xerox",
        ]
        .iter()
        .any(|n| low.contains(n))
            || low == "hp"
        {
            Some(DeviceKind::Printer)
        } else if low.contains("sony interactive") || low.contains("nintendo") || low == "sony" {
            Some(DeviceKind::Console)
        } else if NAS_VENDORS.iter().any(|n| low.contains(n)) {
            Some(DeviceKind::Nas)
        } else if low.contains("sonos") {
            Some(DeviceKind::Speaker)
        } else if ["hikvision", "dahua", "reolink"]
            .iter()
            .any(|n| low.contains(n))
        {
            Some(DeviceKind::Camera)
        } else if low == "apple" || low.starts_with("apple,") || low.starts_with("apple ") {
            Some(DeviceKind::Apple)
        } else {
            None
        };
        if let Some(k) = k {
            return k;
        }
    }
    // 7. TTL hint.
    if host.ttl == Some(128) {
        return DeviceKind::Computer;
    }
    DeviceKind::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::{NameSource, PortState, UpnpInfo};
    use std::net::Ipv4Addr;

    #[derive(Default)]
    struct Case {
        ports: &'static [u16],
        services: &'static [&'static str],
        upnp_type: Option<&'static str>,
        upnp_name: Option<&'static str>,
        mdns: Option<&'static str>,
        nbns: Option<&'static str>,
        vendor: Option<&'static str>,
        ttl: Option<u8>,
        is_self: bool,
        gateway: bool,
    }

    fn host(c: &Case) -> Host {
        let mut h = Host::new(Ipv4Addr::new(192, 0, 2, 50));
        for &p in c.ports {
            h.merge_port(p, PortState::Open, Some(1.0));
        }
        h.merge_port(1, PortState::Closed, None);
        h.merge_mdns_services(c.services);
        if c.upnp_type.is_some() || c.upnp_name.is_some() {
            h.merge_upnp(&UpnpInfo {
                device_type: c.upnp_type.map(str::to_string),
                friendly_name: c.upnp_name.map(str::to_string),
                ..Default::default()
            });
        }
        if let Some(n) = c.mdns {
            h.merge_name(NameSource::Mdns, n);
        }
        if let Some(n) = c.nbns {
            h.merge_name(NameSource::Nbns, n);
        }
        if let Some(t) = c.ttl {
            h.merge_echo(1.0, Some(t));
        }
        if c.is_self {
            h.mark_self();
        }
        if c.gateway {
            h.mark_gateway();
        }
        h
    }

    #[test]
    fn table() {
        use DeviceKind as K;
        let igd = Some("urn:schemas-upnp-org:device:InternetGatewayDevice:1");
        let renderer = Some("urn:schemas-upnp-org:device:MediaRenderer:1");
        let cases: Vec<(Case, K)> = vec![
            (
                Case {
                    is_self: true,
                    ports: &[9100],
                    ..Default::default()
                },
                K::Computer,
            ),
            (
                Case {
                    gateway: true,
                    ports: &[80, 53],
                    ..Default::default()
                },
                K::Router,
            ),
            (
                Case {
                    gateway: true,
                    is_self: true,
                    ..Default::default()
                },
                K::Computer,
            ),
            (
                Case {
                    upnp_type: igd,
                    ports: &[9100],
                    ..Default::default()
                },
                K::Router,
            ),
            (
                Case {
                    upnp_type: renderer,
                    upnp_name: Some("Living room TV"),
                    ..Default::default()
                },
                K::Tv,
            ),
            (
                Case {
                    upnp_type: renderer,
                    upnp_name: Some("Kitchen"),
                    vendor: Some("Sonos"),
                    ..Default::default()
                },
                K::Speaker,
            ),
            (
                Case {
                    upnp_type: Some("urn:schemas-upnp-org:device:Printer:1"),
                    ..Default::default()
                },
                K::Printer,
            ),
            (
                Case {
                    services: &["_ipp._tcp"],
                    ports: &[3389],
                    ..Default::default()
                },
                K::Printer,
            ),
            (
                Case {
                    services: &["_printer._tcp"],
                    ..Default::default()
                },
                K::Printer,
            ),
            (
                Case {
                    services: &["_googlecast._tcp"],
                    ports: &[8008],
                    ..Default::default()
                },
                K::Tv,
            ),
            (
                Case {
                    services: &["_airplay._tcp", "_raop._tcp"],
                    ..Default::default()
                },
                K::Media,
            ),
            (
                Case {
                    services: &["_airplay._tcp", "_raop._tcp"],
                    mdns: Some("MacBook-Pro-7.local"),
                    ..Default::default()
                },
                K::Computer,
            ),
            (
                Case {
                    services: &["_airplay._tcp"],
                    nbns: Some("IPAD-KITCHEN"),
                    ..Default::default()
                },
                K::Tablet,
            ),
            (
                Case {
                    services: &["_raop._tcp"],
                    mdns: Some("Bedroom-Speaker.local"),
                    ..Default::default()
                },
                K::Speaker,
            ),
            (
                Case {
                    services: &["_hap._tcp"],
                    vendor: Some("Espressif"),
                    ..Default::default()
                },
                K::Iot,
            ),
            (
                Case {
                    services: &["_smb._tcp"],
                    vendor: Some("Synology"),
                    ..Default::default()
                },
                K::Nas,
            ),
            (
                Case {
                    services: &["_smb._tcp"],
                    ports: &[5000],
                    ..Default::default()
                },
                K::Nas,
            ),
            (
                Case {
                    services: &["_smb._tcp"],
                    ..Default::default()
                },
                K::Computer,
            ),
            (
                Case {
                    services: &["_companion-link._tcp"],
                    mdns: Some("Annas-iPhone.local"),
                    ..Default::default()
                },
                K::Phone,
            ),
            (
                Case {
                    services: &["_companion-link._tcp"],
                    mdns: Some("iPad.local"),
                    ..Default::default()
                },
                K::Tablet,
            ),
            (
                Case {
                    services: &["_companion-link._tcp"],
                    mdns: Some("MacBook-Air.local"),
                    ..Default::default()
                },
                K::Computer,
            ),
            (
                Case {
                    services: &["_companion-link._tcp"],
                    ..Default::default()
                },
                K::Apple,
            ),
            (
                Case {
                    nbns: Some("DESKTOP-7Q2K"),
                    ..Default::default()
                },
                K::Computer,
            ),
            (
                Case {
                    ports: &[80, 9100],
                    ..Default::default()
                },
                K::Printer,
            ),
            (
                Case {
                    ports: &[631],
                    ..Default::default()
                },
                K::Printer,
            ),
            (
                Case {
                    ports: &[80, 554],
                    ..Default::default()
                },
                K::Camera,
            ),
            (
                Case {
                    ports: &[62078],
                    ..Default::default()
                },
                K::Phone,
            ),
            (
                Case {
                    ports: &[22, 80, 5000],
                    ..Default::default()
                },
                K::Nas,
            ),
            (
                Case {
                    ports: &[548],
                    ..Default::default()
                },
                K::Nas,
            ),
            (
                Case {
                    ports: &[135, 445],
                    ..Default::default()
                },
                K::Computer,
            ),
            (
                Case {
                    ports: &[5357],
                    ..Default::default()
                },
                K::Computer,
            ),
            (
                Case {
                    ports: &[22],
                    vendor: Some("Raspberry Pi Trading"),
                    ..Default::default()
                },
                K::Server,
            ),
            (
                Case {
                    ports: &[22, 80],
                    vendor: Some("Raspberry Pi Trading"),
                    ..Default::default()
                },
                K::Sbc,
            ),
            (
                Case {
                    vendor: Some("Espressif"),
                    ..Default::default()
                },
                K::Iot,
            ),
            (
                Case {
                    vendor: Some("Tuya Smart"),
                    ..Default::default()
                },
                K::Iot,
            ),
            (
                Case {
                    vendor: Some("Hewlett Packard"),
                    ..Default::default()
                },
                K::Printer,
            ),
            (
                Case {
                    vendor: Some("Brother Industries"),
                    ..Default::default()
                },
                K::Printer,
            ),
            (
                Case {
                    vendor: Some("Seiko Epson"),
                    ..Default::default()
                },
                K::Printer,
            ),
            (
                Case {
                    vendor: Some("Canon"),
                    ..Default::default()
                },
                K::Printer,
            ),
            (
                Case {
                    vendor: Some("Sony Interactive Entertainment"),
                    ..Default::default()
                },
                K::Console,
            ),
            (
                Case {
                    vendor: Some("Nintendo"),
                    ..Default::default()
                },
                K::Console,
            ),
            (
                Case {
                    vendor: Some("Hangzhou Hikvision Digital Technology"),
                    ..Default::default()
                },
                K::Camera,
            ),
            (
                Case {
                    vendor: Some("Apple"),
                    ..Default::default()
                },
                K::Apple,
            ),
            (
                Case {
                    vendor: Some("Intel Corporate"),
                    ttl: Some(128),
                    ..Default::default()
                },
                K::Computer,
            ),
            (
                Case {
                    vendor: Some("Intel Corporate"),
                    ttl: Some(64),
                    ..Default::default()
                },
                K::Unknown,
            ),
            (
                Case {
                    ports: &[22, 80],
                    ..Default::default()
                },
                K::Unknown,
            ),
            (Case::default(), K::Unknown),
        ];
        for (i, (c, want)) in cases.iter().enumerate() {
            assert_eq!(classify(&host(c), c.vendor), *want, "case {i}");
        }
    }
}
