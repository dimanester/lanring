//! Default TCP ports, service names and classes (SPEC.md §1.1, §4.2).
//!
//! * [`DEFAULT_PORTS`]: the modest default probe list.
//! * [`service_name`]: a short lower-case name for the services column and
//!   the exports (`ssh`, `http`, `smb`…).
//! * [`class_of`]: which of the four service sub-rings a port lights
//!   ([`ServiceClass`]).
//! * [`http_probe`]: which open ports get an HTTP title request, and
//!   whether over TLS.
//! * [`parse_port_list`] / [`PortList`]: the user's port list
//!   (`22,80,8000-8010`), sorted, without duplicates, without port 0, at
//!   most [`MAX_PORTS`] ports; [`PortList`]'s `Display` prints it back with
//!   runs of three or more consecutive ports folded into ranges.

use std::fmt;
use std::str::FromStr;

/// The ports probed by default (SPEC.md §1.1), ascending.
pub const DEFAULT_PORTS: [u16; 20] = [
    21, 22, 23, 53, 80, 135, 139, 443, 445, 548, 554, 631, 3389, 5000, 5357, 5900, 8080, 8443,
    9100, 62078,
];

/// The largest number of ports a list may hold.
pub const MAX_PORTS: usize = 1024;

/// A short service name for a well-known port, `None` for others.
pub fn service_name(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        81 => "http-81",
        110 => "pop3",
        135 => "msrpc",
        139 => "netbios",
        143 => "imap",
        161 => "snmp",
        389 => "ldap",
        443 => "https",
        445 => "smb",
        515 => "lpd",
        548 => "afp",
        554 => "rtsp",
        631 => "ipp",
        993 => "imaps",
        1883 => "mqtt",
        1900 => "upnp",
        2049 => "nfs",
        3306 => "mysql",
        3389 => "rdp",
        5000 => "http-5000",
        5001 => "https-5001",
        5353 => "mdns",
        5357 => "wsd",
        5432 => "postgres",
        5900 => "vnc",
        6379 => "redis",
        8000 => "http-8000",
        8008 => "http-8008",
        8009 => "cast",
        8080 => "http-alt",
        8081 => "http-8081",
        8123 => "home-assistant",
        8443 => "https-alt",
        8883 => "mqtts",
        8888 => "http-8888",
        9100 => "jetdirect",
        32400 => "plex",
        62078 => "iphone-sync",
        _ => return None,
    })
}

/// The service sub-ring a port belongs to (SPEC.md §4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ServiceClass {
    /// Web interfaces: 80, 443, 8080, 8443, 5000 (and the other common
    /// web ports 81, 5001, 8000, 8008, 8081, 8888).
    Web,
    /// Remote access: 22, 23, 3389, 5900.
    Remote,
    /// File sharing: 21, 139, 445, 548 (and 2049 NFS).
    Files,
    /// Everything else (53, 135, 554, 631, 9100, 5357, 62078, …).
    Other,
}

impl ServiceClass {
    /// All classes in ring order (inner to outer).
    pub const ALL: [ServiceClass; 4] = [
        ServiceClass::Web,
        ServiceClass::Remote,
        ServiceClass::Files,
        ServiceClass::Other,
    ];

    /// The position in [`ServiceClass::ALL`].
    pub fn index(self) -> usize {
        self as usize
    }
}

/// The service class of a port.
pub fn class_of(port: u16) -> ServiceClass {
    match port {
        80 | 81 | 443 | 5000 | 5001 | 8000 | 8008 | 8080 | 8081 | 8443 | 8888 => ServiceClass::Web,
        22 | 23 | 3389 | 5900 => ServiceClass::Remote,
        21 | 139 | 445 | 548 | 2049 => ServiceClass::Files,
        _ => ServiceClass::Other,
    }
}

/// Whether an open port gets an HTTP title request (SPEC.md §2.4):
/// `Some(false)` = plain HTTP (80, 8080, 5000), `Some(true)` = HTTPS over
/// WinHTTP (443, 8443), `None` = no request.
pub fn http_probe(port: u16) -> Option<bool> {
    match port {
        80 | 8080 | 5000 => Some(false),
        443 | 8443 => Some(true),
        _ => None,
    }
}

/// Why a port list was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortListError {
    /// A token that is neither a port nor a range (`abc`, `80-`, `99999`);
    /// the token is included, cut to 32 characters.
    Bad(String),
    /// Port 0 is not a port that can be probed.
    Zero,
    /// A range whose end is below its start (`90-80`).
    Reversed(u16, u16),
    /// More than [`MAX_PORTS`] ports.
    TooMany,
}

impl fmt::Display for PortListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PortListError::Bad(t) => write!(f, "not a port or range: {t:?}"),
            PortListError::Zero => f.write_str("port 0 cannot be probed"),
            PortListError::Reversed(a, b) => write!(f, "range {a}-{b} is reversed"),
            PortListError::TooMany => write!(f, "more than {MAX_PORTS} ports"),
        }
    }
}

impl std::error::Error for PortListError {}

/// Parses one port number (1..=65535) without a sign or spaces.
fn parse_port(token: &str, whole: &str) -> Result<u16, PortListError> {
    if token.is_empty() || token.len() > 5 || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad(whole));
    }
    match token.parse::<u32>() {
        Ok(0) => Err(PortListError::Zero),
        Ok(n) => u16::try_from(n).map_err(|_| bad(whole)),
        Err(_) => Err(bad(whole)),
    }
}

fn bad(token: &str) -> PortListError {
    PortListError::Bad(token.chars().take(32).collect())
}

/// Parses a port list such as `22,80,8000-8010`.
///
/// Tokens are separated by commas, semicolons (the CSV export's separator)
/// or whitespace; empty tokens are ignored, so an empty string is an empty
/// list. A token is a port (1–65535) or an inclusive range `a-b`. The
/// result is sorted ascending without duplicates and has at most
/// [`MAX_PORTS`] entries; the parser never allocates more than that.
pub fn parse_port_list(s: &str) -> Result<Vec<u16>, PortListError> {
    // A bitmap keeps the work bounded however large the ranges are.
    let mut seen = vec![0u64; 1024];
    let mut count = 0usize;
    let mut add = |p: u16| -> Result<(), PortListError> {
        let (word, bit) = (usize::from(p >> 6), p & 63);
        if let Some(w) = seen.get_mut(word)
            && *w & (1 << bit) == 0
        {
            *w |= 1 << bit;
            count += 1;
            if count > MAX_PORTS {
                return Err(PortListError::TooMany);
            }
        }
        Ok(())
    };
    for token in s.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        if token.is_empty() {
            continue;
        }
        match token.split_once('-') {
            None => add(parse_port(token, token)?)?,
            Some((a, b)) => {
                let (a, b) = (parse_port(a, token)?, parse_port(b, token)?);
                if b < a {
                    return Err(PortListError::Reversed(a, b));
                }
                if usize::from(b - a) >= MAX_PORTS {
                    // Too many on its own: refuse before looping.
                    return Err(PortListError::TooMany);
                }
                for p in a..=b {
                    add(p)?;
                }
            }
        }
    }
    let mut out = Vec::with_capacity(count);
    for (i, w) in seen.iter().enumerate() {
        if *w == 0 {
            continue;
        }
        for bit in 0..64u16 {
            if w & (1 << bit) != 0
                && let Ok(p) = u16::try_from(i * 64 + usize::from(bit))
            {
                out.push(p);
            }
        }
    }
    Ok(out)
}

/// A validated port list (see [`parse_port_list`]); `Display` folds runs of
/// three or more consecutive ports into ranges (`22,80,8000-8010`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct PortList(Vec<u16>);

impl PortList {
    /// The default list ([`DEFAULT_PORTS`]).
    pub fn default_ports() -> PortList {
        PortList(DEFAULT_PORTS.to_vec())
    }

    /// Builds a list from arbitrary ports: sorted, deduplicated, port 0
    /// dropped, cut to [`MAX_PORTS`].
    pub fn from_ports(ports: &[u16]) -> PortList {
        let mut v: Vec<u16> = ports.iter().copied().filter(|&p| p != 0).collect();
        v.sort_unstable();
        v.dedup();
        v.truncate(MAX_PORTS);
        PortList(v)
    }

    /// The ports, ascending.
    pub fn ports(&self) -> &[u16] {
        &self.0
    }

    /// Whether the list is empty (port probing off).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl FromStr for PortList {
    type Err = PortListError;

    fn from_str(s: &str) -> Result<PortList, PortListError> {
        parse_port_list(s).map(PortList)
    }
}

impl fmt::Display for PortList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format_port_list(&self.0))
    }
}

/// Formats ascending ports as a list that [`parse_port_list`] reads back:
/// runs of three or more consecutive ports become `a-b`, everything else
/// is comma-separated.
pub fn format_port_list(ports: &[u16]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while let Some(&start) = ports.get(i) {
        let mut j = i;
        while let (Some(&cur), Some(&next)) = (ports.get(j), ports.get(j + 1)) {
            if cur.checked_add(1) != Some(next) {
                break;
            }
            j += 1;
        }
        if !out.is_empty() {
            out.push(',');
        }
        let end = ports.get(j).copied().unwrap_or(start);
        match j - i {
            0 => out.push_str(&start.to_string()),
            1 => out.push_str(&format!("{start},{end}")),
            _ => out.push_str(&format!("{start}-{end}")),
        }
        i = j + 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_sorted_and_named() {
        assert!(DEFAULT_PORTS.windows(2).all(|w| w[0] < w[1]));
        for p in DEFAULT_PORTS {
            assert!(service_name(p).is_some(), "{p}");
        }
        assert_eq!(service_name(22), Some("ssh"));
        assert_eq!(service_name(12345), None);
    }

    #[test]
    fn classes_match_spec_bands() {
        for p in [80, 443, 8080, 8443, 5000] {
            assert_eq!(class_of(p), ServiceClass::Web, "{p}");
        }
        for p in [22, 23, 3389, 5900] {
            assert_eq!(class_of(p), ServiceClass::Remote, "{p}");
        }
        for p in [21, 139, 445, 548] {
            assert_eq!(class_of(p), ServiceClass::Files, "{p}");
        }
        for p in [53, 135, 554, 631, 9100, 5357, 62078, 1] {
            assert_eq!(class_of(p), ServiceClass::Other, "{p}");
        }
        assert_eq!(ServiceClass::Files.index(), 2);
    }

    #[test]
    fn http_probe_ports() {
        assert_eq!(http_probe(80), Some(false));
        assert_eq!(http_probe(5000), Some(false));
        assert_eq!(http_probe(8443), Some(true));
        assert_eq!(http_probe(22), None);
    }

    #[test]
    fn parse_lists() {
        assert_eq!(
            parse_port_list("22,80,8000-8003"),
            Ok(vec![22, 80, 8000, 8001, 8002, 8003])
        );
        assert_eq!(parse_port_list(" 80 , 22;22  443 "), Ok(vec![22, 80, 443]));
        assert_eq!(parse_port_list(""), Ok(vec![]));
        assert_eq!(parse_port_list(",,"), Ok(vec![]));
        assert_eq!(parse_port_list("65535"), Ok(vec![65535]));
        assert_eq!(parse_port_list("5-5"), Ok(vec![5]));
        assert_eq!(parse_port_list("1-1024").map(|v| v.len()), Ok(1024));
        assert_eq!(parse_port_list("10-20,15-25").map(|v| v.len()), Ok(16));
    }

    #[test]
    fn parse_errors() {
        assert_eq!(parse_port_list("0"), Err(PortListError::Zero));
        assert_eq!(parse_port_list("0-10"), Err(PortListError::Zero));
        assert_eq!(
            parse_port_list("90-80"),
            Err(PortListError::Reversed(90, 80))
        );
        assert_eq!(parse_port_list("1-1025"), Err(PortListError::TooMany));
        assert_eq!(parse_port_list("1-65535"), Err(PortListError::TooMany));
        assert_eq!(parse_port_list("1-1024,2000"), Err(PortListError::TooMany));
        for bad in [
            "abc",
            "65536",
            "80-",
            "-80",
            "+80",
            "1-2-3",
            "99999999999",
            "٣",
        ] {
            assert!(
                matches!(parse_port_list(bad), Err(PortListError::Bad(_))),
                "{bad:?}"
            );
        }
        let long = "x".repeat(100);
        match parse_port_list(&long) {
            Err(PortListError::Bad(t)) => assert_eq!(t.len(), 32),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn display_round_trip() {
        let list: PortList = "8000-8010,22,80,81,443,444,445".parse().unwrap();
        assert_eq!(list.to_string(), "22,80,81,443-445,8000-8010");
        assert_eq!(list.to_string().parse::<PortList>().unwrap(), list);
        assert_eq!(
            PortList::default_ports()
                .to_string()
                .parse::<PortList>()
                .unwrap(),
            PortList::default_ports()
        );
        assert_eq!(PortList::from_ports(&[0, 5, 3, 5, 4]).to_string(), "3-5");
        assert_eq!(format_port_list(&[]), "");
        assert_eq!(format_port_list(&[65534, 65535]), "65534,65535");
        assert_eq!(format_port_list(&[65533, 65534, 65535]), "65533-65535");
        let mut rng = crate::synth::Rng::new(3);
        for _ in 0..300 {
            let ports: Vec<u16> = (0..rng.below(50))
                .map(|_| rng.below(65536) as u16)
                .collect();
            let list = PortList::from_ports(&ports);
            assert_eq!(list.to_string().parse::<PortList>().unwrap(), list);
        }
    }
}
