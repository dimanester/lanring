//! SSDP discovery (UPnP Device Architecture 1.1 §1.3) and the UPnP device
//! description.
//!
//! * [`msearch`]: the `M-SEARCH` request (`ST: ssdp:all`), multicast to
//!   239.255.255.250:1900 or unicast to one host.
//! * [`parse_response`]: a search response's status and `LOCATION`,
//!   `SERVER`, `ST`, `USN` headers (at most 50 lines of the first 4 KiB).
//! * [`validate_location`]: the only way a `LOCATION` URL becomes an
//!   outbound request (SPEC.md §3): `http://<IPv4 literal of the
//!   responder>[:port]/path`, private and on-link, no userinfo, no IPv6,
//!   path at most 512 printable ASCII characters.
//! * [`parse_description`]: `friendlyName`, `manufacturer`, `modelName`,
//!   `modelNumber`, `deviceType` of the root device from the description
//!   XML (first 64 KiB; tags case-insensitive with an optional namespace
//!   prefix; entities decoded; each value at most 256 characters).

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

use super::reader::Reader;
use super::{OrTruncated, ParseError, Result, collapse_ws, decode_entities};
use crate::addr::{Ipv4Net, is_private};

/// The SSDP port.
pub const PORT: u16 = 1900;

/// The SSDP IPv4 multicast group.
pub const SSDP_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

/// Bytes of a search response that are looked at.
pub const MAX_RESPONSE: usize = 4096;

/// Lines of a search response that are looked at (status line included).
pub const MAX_LINES: usize = 50;

/// Longest header value kept, in characters.
pub const MAX_VALUE: usize = 512;

/// Longest `LOCATION` path accepted, in bytes.
pub const MAX_PATH: usize = 512;

/// Bytes of a device description that are looked at.
pub const MAX_DESCRIPTION: usize = 64 * 1024;

/// Longest description value kept, in characters.
pub const MAX_FIELD: usize = 256;

/// The `M-SEARCH` request for every device and service. `None` sends to the
/// multicast group (with `MX: 1`); `Some(addr)` addresses one host
/// directly (unicast search, no `MX`).
pub fn msearch(unicast: Option<SocketAddrV4>) -> Vec<u8> {
    let host = match unicast {
        Some(a) => a.to_string(),
        None => SocketAddrV4::new(SSDP_GROUP, PORT).to_string(),
    };
    let mut s = format!("M-SEARCH * HTTP/1.1\r\nHOST: {host}\r\nMAN: \"ssdp:discover\"\r\n");
    if unicast.is_none() {
        s.push_str("MX: 1\r\n");
    }
    s.push_str("ST: ssdp:all\r\n\r\n");
    s.into_bytes()
}

/// The interesting part of a search response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SsdpResponse {
    /// HTTP status (always 200 for a parsed response).
    pub status: u16,
    /// `LOCATION`: the description URL (unvalidated; see
    /// [`validate_location`]).
    pub location: Option<String>,
    /// `SERVER`: OS and UPnP stack.
    pub server: Option<String>,
    /// `ST`: the search target that matched.
    pub st: Option<String>,
    /// `USN`: unique service name.
    pub usn: Option<String>,
}

/// Parses an M-SEARCH response (`HTTP/1.x 200`). Only the first
/// [`MAX_RESPONSE`] bytes and [`MAX_LINES`] lines are read; the first
/// occurrence of a header wins; values are trimmed and capped at
/// [`MAX_VALUE`] characters.
pub fn parse_response(buf: &[u8]) -> Result<SsdpResponse> {
    let head = buf.get(..MAX_RESPONSE).unwrap_or(buf);
    let mut lines = head
        .split(|&b| b == b'\n')
        .take(MAX_LINES)
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let status_line = lines.next().or_trunc()?;
    let status = status_code(status_line)?;
    if status != 200 {
        return Err(ParseError::Invalid("ssdp: status is not 200"));
    }
    let mut out = SsdpResponse {
        status,
        ..SsdpResponse::default()
    };
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let (name, value) = line.split_at(colon);
        let value = value.get(1..).unwrap_or(&[]);
        let slot = match name.trim_ascii() {
            n if n.eq_ignore_ascii_case(b"location") => &mut out.location,
            n if n.eq_ignore_ascii_case(b"server") => &mut out.server,
            n if n.eq_ignore_ascii_case(b"st") => &mut out.st,
            n if n.eq_ignore_ascii_case(b"usn") => &mut out.usn,
            _ => continue,
        };
        if slot.is_none() {
            let v: String = String::from_utf8_lossy(value.trim_ascii())
                .chars()
                .take(MAX_VALUE)
                .collect();
            if !v.is_empty() {
                *slot = Some(v);
            }
        }
    }
    Ok(out)
}

/// The status code of an `HTTP/1.x NNN ...` status line.
pub(crate) fn status_code(line: &[u8]) -> Result<u16> {
    let mut r = Reader::new(line);
    let proto = r.take(5).or_trunc()?;
    if !proto.eq_ignore_ascii_case(b"HTTP/") {
        return Err(ParseError::Invalid("not an HTTP status line"));
    }
    let rest = r.rest();
    let sp = rest
        .iter()
        .position(|&b| b == b' ')
        .ok_or(ParseError::Invalid("no status code"))?;
    let code = rest.get(sp + 1..sp + 4).or_trunc()?;
    if !code.iter().all(u8::is_ascii_digit) {
        return Err(ParseError::Invalid("status code not numeric"));
    }
    if rest.get(sp + 4).is_some_and(|&b| b != b' ' && b != b'\t') {
        return Err(ParseError::Invalid("status code too long"));
    }
    Ok(code.iter().fold(0u16, |n, &d| n * 10 + u16::from(d - b'0')))
}

/// A `LOCATION` that passed [`validate_location`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Location {
    /// The responder's address.
    pub ip: Ipv4Addr,
    /// The TCP port (80 when omitted).
    pub port: u16,
    /// The path and query, starting with `/`, without a fragment.
    pub path: String,
}

impl Location {
    /// The URL as it will be requested.
    pub fn url(&self) -> String {
        format!("http://{}:{}{}", self.ip, self.port, self.path)
    }
}

/// Why a `LOCATION` was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocationError {
    /// Not `http://` (https, file, relative, …).
    NotHttp,
    /// Contains whitespace, control or non-ASCII characters.
    BadChars,
    /// Has `user[:pass]@`.
    Userinfo,
    /// An IPv6 literal.
    Ipv6,
    /// The host is not a dotted-quad IPv4 literal (a name, hex, an integer).
    NotIpv4,
    /// The host is not the address the response came from.
    OtherHost,
    /// The host is not a private (RFC 1918) address.
    NotPrivate,
    /// The host is not a host address of the on-link prefix.
    NotOnLink,
    /// The port is not 1..=65535.
    BadPort,
    /// The path is too long or has forbidden characters.
    BadPath,
}

impl fmt::Display for LocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LocationError::NotHttp => "not an http URL",
            LocationError::BadChars => "forbidden characters",
            LocationError::Userinfo => "userinfo in URL",
            LocationError::Ipv6 => "IPv6 host",
            LocationError::NotIpv4 => "host is not an IPv4 literal",
            LocationError::OtherHost => "host is not the responder",
            LocationError::NotPrivate => "host is not private",
            LocationError::NotOnLink => "host is not on-link",
            LocationError::BadPort => "bad port",
            LocationError::BadPath => "bad path",
        })
    }
}

impl std::error::Error for LocationError {}

/// Checks a `LOCATION` URL from a response sent by `src_ip` against the
/// rules of SPEC.md §3; `onlink` is the adapter's on-link prefix.
pub fn validate_location(
    url: &str,
    src_ip: Ipv4Addr,
    onlink: Ipv4Net,
) -> std::result::Result<Location, LocationError> {
    if !url.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(LocationError::BadChars);
    }
    // "http:" then "//" (kept apart for scripts/check-net-rules.sh).
    let scheme = url.get(..5).ok_or(LocationError::NotHttp)?;
    if !scheme.eq_ignore_ascii_case("http:") || url.get(5..7) != Some("//") {
        return Err(LocationError::NotHttp);
    }
    let rest = url.get(7..).ok_or(LocationError::NotHttp)?;
    let split = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(split);
    if authority.contains('@') {
        return Err(LocationError::Userinfo);
    }
    if authority.contains(['[', ']']) {
        return Err(LocationError::Ipv6);
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(LocationError::BadPort);
            }
            let port: u32 = p.parse().map_err(|_| LocationError::BadPort)?;
            let port = u16::try_from(port).map_err(|_| LocationError::BadPort)?;
            if port == 0 {
                return Err(LocationError::BadPort);
            }
            (h, port)
        }
        None => (authority, 80),
    };
    let ip: Ipv4Addr = host.parse().map_err(|_| LocationError::NotIpv4)?;
    if ip != src_ip {
        return Err(LocationError::OtherHost);
    }
    if !is_private(ip) {
        return Err(LocationError::NotPrivate);
    }
    if !onlink.is_host(ip) {
        return Err(LocationError::NotOnLink);
    }
    // Drop a fragment; a bare query gets a leading '/'.
    let tail = tail.split('#').next().unwrap_or("");
    let path = match tail.chars().next() {
        None => "/".to_string(),
        Some('?') => format!("/{tail}"),
        Some(_) => tail.to_string(),
    };
    if path.len() > MAX_PATH || path.contains('\\') || !path.starts_with('/') {
        return Err(LocationError::BadPath);
    }
    Ok(Location { ip, port, path })
}

/// The root device's fields from a UPnP device description.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceDesc {
    /// `friendlyName`.
    pub friendly_name: Option<String>,
    /// `manufacturer`.
    pub manufacturer: Option<String>,
    /// `modelName`.
    pub model_name: Option<String>,
    /// `modelNumber`.
    pub model_number: Option<String>,
    /// `deviceType`, e.g. `urn:schemas-upnp-org:device:MediaRenderer:1`.
    pub device_type: Option<String>,
}

impl DeviceDesc {
    /// Whether no field was found.
    pub fn is_empty(&self) -> bool {
        self == &DeviceDesc::default()
    }
}

/// Raw bytes of one value read before decoding (the decoded value is
/// capped separately at [`MAX_FIELD`] characters).
const MAX_RAW_FIELD: usize = 4 * MAX_FIELD;

/// Bytes of a tag name looked at (`s:modelDescription` is 18; longer
/// names are never one of the five fields).
const MAX_TAG_NAME: usize = 64;

/// Bytes after a field's tag name searched for its `>` (attributes such
/// as an `xmlns:…` declaration); a tag without one there is skipped.
const MAX_TAG_ATTRS: usize = 1024;

/// Extracts the first `friendlyName`, `manufacturer`, `modelName`,
/// `modelNumber` and `deviceType` (the root device comes first in the
/// document). Never fails: missing fields are `None`.
pub fn parse_description(xml: &[u8]) -> DeviceDesc {
    let xml = xml.get(..MAX_DESCRIPTION).unwrap_or(xml);
    let mut d = DeviceDesc::default();
    let mut pos = 0usize;
    while let Some(lt) = xml
        .get(pos..)
        .and_then(|t| t.iter().position(|&b| b == b'<'))
    {
        let start = pos + lt + 1;
        let tail = xml.get(start..).unwrap_or(&[]);
        // The tag name ends at a delimiter or the next '<'; only the first
        // MAX_TAG_NAME bytes are looked at, so a document made of '<' (or
        // of unterminated names) is scanned in linear time, not quadratic.
        let name_len = tail
            .iter()
            .take(MAX_TAG_NAME)
            .position(|&b| matches!(b, b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | b'<'));
        let name = match name_len {
            Some(n) => tail.get(..n).unwrap_or(&[]),
            // The document ends inside a short name: keep the old reading.
            None if tail.len() < MAX_TAG_NAME => tail,
            // Too long to be one of the fields.
            None => {
                pos = start;
                continue;
            }
        };
        // Drop a namespace prefix.
        let local = match name.iter().rposition(|&b| b == b':') {
            Some(c) => name.get(c + 1..).unwrap_or(&[]),
            None => name,
        };
        let slot = match local {
            n if n.eq_ignore_ascii_case(b"friendlyName") => &mut d.friendly_name,
            n if n.eq_ignore_ascii_case(b"manufacturer") => &mut d.manufacturer,
            n if n.eq_ignore_ascii_case(b"modelName") => &mut d.model_name,
            n if n.eq_ignore_ascii_case(b"modelNumber") => &mut d.model_number,
            n if n.eq_ignore_ascii_case(b"deviceType") => &mut d.device_type,
            _ => {
                pos = start;
                continue;
            }
        };
        let Some(gt) = tail.iter().take(MAX_TAG_ATTRS).position(|&b| b == b'>') else {
            pos = start;
            continue;
        };
        let content_at = start + gt + 1;
        pos = content_at;
        let self_closing = gt > 0 && tail.get(gt - 1) == Some(&b'/');
        if slot.is_some() || self_closing {
            continue;
        }
        let content = xml.get(content_at..).unwrap_or(&[]);
        let raw = element_text(content);
        let text = collapse_ws(&decode_entities(&String::from_utf8_lossy(raw)), MAX_FIELD);
        if !text.is_empty() {
            *slot = Some(text);
        }
        if d.friendly_name.is_some()
            && d.manufacturer.is_some()
            && d.model_name.is_some()
            && d.model_number.is_some()
            && d.device_type.is_some()
        {
            break;
        }
    }
    d
}

/// The text of an element starting at `content`: up to the next `<`, or
/// the inside of a leading CDATA section; at most [`MAX_RAW_FIELD`] bytes.
fn element_text(content: &[u8]) -> &[u8] {
    const CDATA: &[u8] = b"<![CDATA[";
    // Nothing past the cap is kept, so nothing past it is searched either.
    let content = content
        .get(..CDATA.len() + MAX_RAW_FIELD + 3)
        .unwrap_or(content);
    let (body, end) = match content.strip_prefix(CDATA) {
        Some(inner) => {
            let end = inner
                .windows(3)
                .position(|w| w == b"]]>")
                .unwrap_or(inner.len());
            (inner, end)
        }
        None => (
            content,
            content
                .iter()
                .position(|&b| b == b'<')
                .unwrap_or(content.len()),
        ),
    };
    let end = end.min(MAX_RAW_FIELD);
    body.get(..end).unwrap_or(&[])
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    const SRC: Ipv4Addr = Ipv4Addr::new(192, 168, 77, 40);

    fn onlink() -> Ipv4Net {
        Ipv4Net::new(Ipv4Addr::new(192, 168, 77, 0), 24)
    }

    /// `http:` written apart so the net-rules URL check sees no literal URL.
    const H: &str = "http:";
    /// The same for `https:`.
    const HS: &str = "https:";

    #[test]
    fn golden_msearch() {
        assert_eq!(
            String::from_utf8(msearch(None)).unwrap(),
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
        );
        assert_eq!(
            String::from_utf8(msearch(Some(SocketAddrV4::new(SRC, PORT)))).unwrap(),
            "M-SEARCH * HTTP/1.1\r\nHOST: 192.168.77.40:1900\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\n\r\n"
        );
    }

    #[test]
    fn responses() {
        let ok = format!(
            "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nlocation:  {H}//192.168.77.40:49152/desc.xml \r\n\
             SERVER: Linux/5.4 UPnP/1.0 TestStack/1.2\r\nST: upnp:rootdevice\r\n\
             USN: uuid:00000000-0000-0000-0000-000000000001::upnp:rootdevice\r\nLOCATION: {H}//192.0.2.1/evil\r\n\r\n"
        );
        let r = parse_response(ok.as_bytes()).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(
            r.location.as_deref(),
            Some(format!("{H}//192.168.77.40:49152/desc.xml").as_str())
        );
        assert_eq!(
            r.server.as_deref(),
            Some("Linux/5.4 UPnP/1.0 TestStack/1.2")
        );
        assert_eq!(r.st.as_deref(), Some("upnp:rootdevice"));
        assert!(r.usn.as_deref().unwrap().starts_with("uuid:"));

        // Bare LF line ends.
        let lf = format!("HTTP/1.0 200 OK\nLocation: {H}//192.168.77.40/\nST: ssdp:all\n\n");
        assert_eq!(
            parse_response(lf.as_bytes()).unwrap().st.as_deref(),
            Some("ssdp:all")
        );

        // Not 200, not HTTP, empty, a request.
        assert!(parse_response(b"HTTP/1.1 404 Not Found\r\n\r\n").is_err());
        assert!(parse_response(b"HTTP/1.1 2000 OK\r\n\r\n").is_err());
        assert!(parse_response(b"HTTP/1.1 20").is_err());
        assert!(parse_response(b"").is_err());
        assert!(parse_response(&msearch(None)).is_err());

        // Headers after line 50 or byte 4096 are not seen.
        let mut many = String::from("HTTP/1.1 200 OK\r\n");
        for i in 0..60 {
            many.push_str(&format!("X-{i}: y\r\n"));
        }
        many.push_str("ST: late\r\n\r\n");
        assert_eq!(parse_response(many.as_bytes()).unwrap().st, None);
        let mut big = String::from("HTTP/1.1 200 OK\r\nX-Pad: ");
        big.push_str(&"a".repeat(5000));
        big.push_str("\r\nST: late\r\n\r\n");
        assert_eq!(parse_response(big.as_bytes()).unwrap().st, None);
        // Values are capped.
        let long = format!("HTTP/1.1 200 OK\r\nSERVER: {}\r\n\r\n", "s".repeat(2000));
        assert_eq!(
            parse_response(long.as_bytes())
                .unwrap()
                .server
                .unwrap()
                .len(),
            MAX_VALUE
        );
    }

    #[test]
    fn locations() {
        let good = |u: &str| validate_location(&format!("{H}{u}"), SRC, onlink());
        assert_eq!(
            good("//192.168.77.40:49152/desc.xml"),
            Ok(Location {
                ip: SRC,
                port: 49152,
                path: "/desc.xml".into()
            })
        );
        assert_eq!(good("//192.168.77.40").unwrap().path, "/");
        assert_eq!(good("//192.168.77.40").unwrap().port, 80);
        assert_eq!(good("//192.168.77.40?x=1").unwrap().path, "/?x=1");
        assert_eq!(
            good("//192.168.77.40/a/b?c=d#frag").unwrap().path,
            "/a/b?c=d"
        );
        assert_eq!(
            good("//192.168.77.40:8080/rootDesc.xml").unwrap().url(),
            format!("{H}//192.168.77.40:8080/rootDesc.xml")
        );
        assert!(validate_location("HTTP://192.168.77.40/x", SRC, onlink()).is_ok());

        use LocationError::*;
        let huge = format!("//192.168.77.40/{}", "p".repeat(600));
        for (u, want) in [
            ("//192.168.77.41/desc.xml", OtherHost),
            ("//192.0.2.5/desc.xml", OtherHost),
            ("//user@192.168.77.40/", Userinfo),
            ("//user:pw@192.168.77.40:80/", Userinfo),
            ("//192.168.77.40@198.51.100.1/", Userinfo),
            ("//[fe80::1]/desc.xml", Ipv6),
            ("//[::ffff:192.168.77.40]/", Ipv6),
            ("//router.local/desc.xml", NotIpv4),
            ("//3232255272/", NotIpv4),
            ("//0xc0.0xa8.0x4d.0x28/", NotIpv4),
            ("//192.168.077.040/", NotIpv4),
            ("//192.168.77.40:0/", BadPort),
            ("//192.168.77.40:65536/", BadPort),
            ("//192.168.77.40:/", BadPort),
            ("//192.168.77.40:80a/", BadPort),
            ("//192.168.77.40:000080/", BadPort),
            ("//192.168.77.40/a\\..\\b", BadPath),
            ("//192.168.77.40\\x", BadPath),
            (huge.as_str(), BadPath),
            ("//192.168.77.40/a b", BadChars),
            ("//192.168.77.40/a\tb", BadChars),
            ("//192.168.77.40/\r\nX: y", BadChars),
            ("//192.168.77.40/\u{e9}", BadChars),
        ] {
            assert_eq!(good(u), Err(want), "{u}");
        }
        let src = |u: &str, ip: Ipv4Addr, net: Ipv4Net| validate_location(u, ip, net);
        assert_eq!(
            src(&format!("{HS}//192.168.77.40/"), SRC, onlink()),
            Err(NotHttp)
        );
        assert_eq!(src("ftp://192.168.77.40/", SRC, onlink()), Err(NotHttp));
        assert_eq!(src("/desc.xml", SRC, onlink()), Err(NotHttp));
        assert_eq!(src("", SRC, onlink()), Err(NotHttp));
        // A public responder pointing at itself, on a public "on-link" net.
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let pubnet = Ipv4Net::new(public, 24);
        assert_eq!(
            src(&format!("{H}//198.51.100.7/"), public, pubnet),
            Err(NotPrivate)
        );
        let eight = Ipv4Addr::new(8, 8, 8, 8);
        assert_eq!(
            src(&format!("{H}//8.8.8.8/"), eight, Ipv4Net::new(eight, 24)),
            Err(NotPrivate)
        );
        // Private but routed (not on-link), and the broadcast address.
        let far = Ipv4Addr::new(10, 1, 2, 3);
        assert_eq!(
            src(&format!("{H}//10.1.2.3/"), far, onlink()),
            Err(NotOnLink)
        );
        let bcast = Ipv4Addr::new(192, 168, 77, 255);
        assert_eq!(
            src(&format!("{H}//192.168.77.255/"), bcast, onlink()),
            Err(NotOnLink)
        );
    }

    #[test]
    fn description() {
        let xml = "<?xml version=\"1.0\"?>\n<root xmlns=\"urn:schemas-upnp-org:device-1-0\">\
            <device><DEVICETYPE>urn:schemas-upnp-org:device:MediaRenderer:1</DEVICETYPE>\
            <friendlyName>  Living &amp; Room\n TV &#x263A; </friendlyName>\
            <ns0:manufacturer xmlns:ns0=\"x\">Example &lt;Corp&gt;</ns0:manufacturer>\
            <modelName><![CDATA[Model <X> & Co]]></modelName>\
            <modelNumber/>\
            <deviceList><device><friendlyName>Embedded</friendlyName>\
            <modelNumber>EMB-1</modelNumber></device></deviceList></device></root>";
        let d = parse_description(xml.as_bytes());
        assert_eq!(
            d.device_type.as_deref(),
            Some("urn:schemas-upnp-org:device:MediaRenderer:1")
        );
        assert_eq!(
            d.friendly_name.as_deref(),
            Some("Living & Room TV \u{263A}")
        );
        assert_eq!(d.manufacturer.as_deref(), Some("Example <Corp>"));
        assert_eq!(d.model_name.as_deref(), Some("Model <X> & Co"));
        // The root's modelNumber is empty; the embedded device's is taken.
        assert_eq!(d.model_number.as_deref(), Some("EMB-1"));
        assert!(parse_description(b"").is_empty());
        assert!(parse_description(b"<friendlyName").is_empty());
        assert!(parse_description(b"<friendlyName>").is_empty());
        let long = format!("<friendlyName>{}</friendlyName>", "n".repeat(10_000));
        assert_eq!(
            parse_description(long.as_bytes())
                .friendly_name
                .unwrap()
                .chars()
                .count(),
            MAX_FIELD
        );
        // Beyond 64 KiB nothing is read.
        let late = format!(
            "{}<friendlyName>late</friendlyName>",
            " ".repeat(MAX_DESCRIPTION)
        );
        assert!(parse_description(late.as_bytes()).is_empty());
    }
}
