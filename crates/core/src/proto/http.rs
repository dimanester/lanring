//! The HTTP side of LanRing: page titles of web UIs and UPnP device
//! descriptions (SPEC.md §1.1, §2.4, §3).
//!
//! * [`get_request`]: the fixed HTTP/1.0 `GET` request (no cookies, no
//!   auth, `Connection: close`). `lanring-win`'s `http_get` sends exactly
//!   these bytes.
//! * [`parse_head`]: status and headers (at most [`MAX_HEADERS`] headers,
//!   each line at most [`MAX_LINE`] bytes).
//! * [`decode_chunked`]: `Transfer-Encoding: chunked` with an output cap.
//! * [`parse_response`]: head plus the (de-chunked, capped) body.
//! * [`title`]: the page `<title>` (first 64 KiB; raw text at most 512
//!   bytes; entities decoded; UTF-8, the declared windows-1251/1252
//!   charset, else Windows-1252; whitespace collapsed; at most 120
//!   characters).

use std::net::Ipv4Addr;

use super::{ParseError, Result, collapse_ws, decode_entities, find_ci};

/// Bytes of a response that are looked at (the read cap in `lanring-win`).
pub const MAX_BODY: usize = 64 * 1024;
/// Headers kept from one response.
pub const MAX_HEADERS: usize = 100;
/// Longest header line accepted, in bytes.
pub const MAX_LINE: usize = 8 * 1024;
/// Longest request path, in bytes.
pub const MAX_PATH: usize = 512;
/// Raw `<title>` bytes looked at.
pub const MAX_TITLE_RAW: usize = 512;
/// Longest title returned, in characters.
pub const MAX_TITLE: usize = 120;

/// The request `GET path HTTP/1.0` for `ip:port`; the `Host` header omits
/// the port when it is 80. `None` unless `path` starts with `/`, is at most
/// [`MAX_PATH`] bytes and consists of printable ASCII without spaces.
///
/// ```text
/// GET /path HTTP/1.0\r\n
/// Host: 192.168.77.1:8080\r\n
/// User-Agent: LanRing/0.1.0\r\n
/// Accept: text/html\r\n
/// Connection: close\r\n
/// \r\n
/// ```
pub fn get_request(ip: Ipv4Addr, port: u16, path: &str) -> Option<Vec<u8>> {
    if !path.starts_with('/')
        || path.len() > MAX_PATH
        || !path.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return None;
    }
    let host = if port == 80 {
        ip.to_string()
    } else {
        format!("{ip}:{port}")
    };
    let version = env!("CARGO_PKG_VERSION");
    Some(
        format!(
            "GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: LanRing/{version}\r\n\
             Accept: text/html\r\nConnection: close\r\n\r\n"
        )
        .into_bytes(),
    )
}

/// A response status line and headers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Head {
    /// The status code.
    pub status: u16,
    /// Headers in order (names as sent; values trimmed, lossy UTF-8).
    pub headers: Vec<(String, String)>,
    /// Whether the blank line ending the head was seen. When false the
    /// response was cut inside the head; the complete lines are parsed.
    pub complete: bool,
}

impl Head {
    /// The first value of header `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// `Server`.
    pub fn server(&self) -> Option<&str> {
        self.header("server")
    }

    /// `Location` (recorded for 3xx, never followed).
    pub fn location(&self) -> Option<&str> {
        self.header("location")
    }

    /// `Content-Type`.
    pub fn content_type(&self) -> Option<&str> {
        self.header("content-type")
    }

    /// `Content-Length`, when it is a plain decimal number.
    pub fn content_length(&self) -> Option<usize> {
        let v = self.header("content-length")?;
        if v.is_empty() || v.len() > 18 || !v.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        v.parse().ok()
    }

    /// `Transfer-Encoding: chunked`.
    pub fn is_chunked(&self) -> bool {
        self.header("transfer-encoding").is_some_and(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("chunked"))
        })
    }

    /// A redirect status (3xx).
    pub fn is_redirect(&self) -> bool {
        (300..400).contains(&self.status)
    }
}

/// Splits `buf` at the first line end; returns (line without CR/LF, rest).
fn split_line(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let nl = buf.iter().position(|&b| b == b'\n')?;
    let (line, rest) = buf.split_at(nl);
    let rest = rest.get(1..).unwrap_or(&[]);
    Some((line.strip_suffix(b"\r").unwrap_or(line), rest))
}

/// Parses the status line and headers. Returns the head and the offset of
/// the body. Errors on a missing or malformed status line and on a header
/// line longer than [`MAX_LINE`]; headers past [`MAX_HEADERS`] are skipped.
pub fn parse_head(buf: &[u8]) -> Result<(Head, usize)> {
    let buf = buf.get(..MAX_BODY).unwrap_or(buf);
    let (status_line, mut rest) = match split_line(buf) {
        Some(x) => x,
        None if buf.len() > MAX_LINE => return Err(ParseError::Invalid("http: line too long")),
        None => (buf, &[][..]),
    };
    if status_line.len() > MAX_LINE {
        return Err(ParseError::Invalid("http: line too long"));
    }
    let status = super::ssdp::status_code(status_line)?;
    let mut head = Head {
        status,
        ..Head::default()
    };
    loop {
        let Some((line, after)) = split_line(rest) else {
            if rest.len() > MAX_LINE {
                return Err(ParseError::Invalid("http: line too long"));
            }
            // Cut inside the head: keep the complete lines.
            return Ok((head, buf.len()));
        };
        if line.len() > MAX_LINE {
            return Err(ParseError::Invalid("http: line too long"));
        }
        rest = after;
        if line.is_empty() {
            head.complete = true;
            return Ok((head, buf.len() - rest.len()));
        }
        if head.headers.len() >= MAX_HEADERS {
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let (name, value) = line.split_at(colon);
        let value = value.get(1..).unwrap_or(&[]);
        let name = String::from_utf8_lossy(name.trim_ascii()).into_owned();
        if name.is_empty() {
            continue;
        }
        let value = String::from_utf8_lossy(value.trim_ascii()).into_owned();
        head.headers.push((name, value));
    }
}

/// Decodes a chunked body; stops at the last chunk, at malformed framing
/// or after `cap` bytes of output. Returns the data and whether the
/// terminating zero-size chunk was reached.
pub fn decode_chunked(body: &[u8], cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let Some((line, after)) = split_line(rest) else {
            return (out, false);
        };
        if line.len() > 1024 {
            return (out, false);
        }
        let size_hex = line
            .split(|&b| b == b';')
            .next()
            .unwrap_or(&[])
            .trim_ascii();
        if size_hex.is_empty() || size_hex.len() > 8 || !size_hex.iter().all(u8::is_ascii_hexdigit)
        {
            return (out, false);
        }
        let size = size_hex.iter().fold(0usize, |n, &d| {
            let v = char::from(d).to_digit(16).unwrap_or(0) as usize;
            (n << 4) | v
        });
        if size == 0 {
            return (out, true);
        }
        let avail = after.len().min(size);
        let (data, tail) = after.split_at(avail);
        let room = cap.saturating_sub(out.len());
        out.extend_from_slice(data.get(..room.min(data.len())).unwrap_or(&[]));
        if out.len() >= cap || avail < size {
            return (out, false);
        }
        rest = tail
            .strip_prefix(b"\r\n")
            .or_else(|| tail.strip_prefix(b"\n"))
            .unwrap_or(tail);
    }
}

/// A parsed response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Response {
    /// Status and headers.
    pub head: Head,
    /// The body: de-chunked, cut at `Content-Length`, at most
    /// [`MAX_BODY`] bytes.
    pub body: Vec<u8>,
}

/// Parses a whole (possibly cut-off) response.
pub fn parse_response(buf: &[u8]) -> Result<Response> {
    let (head, at) = parse_head(buf)?;
    let raw = buf.get(at..).unwrap_or(&[]);
    let body = if head.is_chunked() {
        decode_chunked(raw, MAX_BODY).0
    } else {
        let len = head
            .content_length()
            .unwrap_or(raw.len())
            .min(raw.len())
            .min(MAX_BODY);
        raw.get(..len).unwrap_or(&[]).to_vec()
    };
    Ok(Response { head, body })
}

/// A character encoding the title decoder knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Charset {
    Utf8,
    Win1251,
    Win1252,
}

/// The charset named after `charset=` in `s` (a Content-Type value or
/// a `<meta>` tag), if it is one we decode.
fn charset_in(s: &[u8]) -> Option<Charset> {
    let at = find_ci(s, b"charset", 0)?;
    let tail = s.get(at + 7..)?;
    let tail = tail
        .trim_ascii_start()
        .strip_prefix(b"=")?
        .trim_ascii_start();
    let tail = tail
        .strip_prefix(b"\"")
        .or_else(|| tail.strip_prefix(b"'"))
        .unwrap_or(tail);
    let len = tail
        .iter()
        .take(40)
        .position(|b| !(b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_'))
        .unwrap_or(tail.len().min(40));
    let name = tail.get(..len)?;
    let eq = |n: &str| name.eq_ignore_ascii_case(n.as_bytes());
    if eq("utf-8") || eq("utf8") {
        Some(Charset::Utf8)
    } else if eq("windows-1251") || eq("cp1251") || eq("x-cp1251") {
        Some(Charset::Win1251)
    } else if eq("windows-1252")
        || eq("cp1252")
        || eq("iso-8859-1")
        || eq("latin1")
        || eq("iso8859-1")
        || eq("us-ascii")
    {
        Some(Charset::Win1252)
    } else {
        None
    }
}

/// Windows-1252 0x80..=0x9F (the undefined five map to C1 controls, as in
/// the WHATWG encoding standard; they are dropped later).
const CP1252_80: [u16; 32] = [
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
    0x0152, 0x008D, 0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
];

/// Windows-1251 0x80..=0xBF (0xC0..=0xFF are U+0410..=U+044F).
const CP1251_80: [u16; 64] = [
    0x0402, 0x0403, 0x201A, 0x0453, 0x201E, 0x2026, 0x2020, 0x2021, 0x20AC, 0x2030, 0x0409, 0x2039,
    0x040A, 0x040C, 0x040B, 0x040F, 0x0452, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x0098, 0x2122, 0x0459, 0x203A, 0x045A, 0x045C, 0x045B, 0x045F, 0x00A0, 0x040E, 0x045E, 0x0408,
    0x00A4, 0x0490, 0x00A6, 0x00A7, 0x0401, 0x00A9, 0x0404, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x0407,
    0x00B0, 0x00B1, 0x0406, 0x0456, 0x0491, 0x00B5, 0x00B6, 0x00B7, 0x0451, 0x2116, 0x0454, 0x00BB,
    0x0458, 0x0405, 0x0455, 0x0457,
];

/// Decodes one byte of a single-byte Windows code page.
fn single_byte(b: u8, cs: Charset) -> char {
    let code = match (cs, b) {
        (_, 0..=0x7F) => u32::from(b),
        (Charset::Win1251, 0xC0..=0xFF) => 0x0410 + u32::from(b - 0xC0),
        (Charset::Win1251, _) => CP1251_80
            .get(usize::from(b - 0x80))
            .map_or(0xFFFD, |&c| u32::from(c)),
        (_, 0x80..=0x9F) => CP1252_80
            .get(usize::from(b - 0x80))
            .map_or(0xFFFD, |&c| u32::from(c)),
        _ => u32::from(b),
    };
    char::from_u32(code).unwrap_or('\u{FFFD}')
}

/// Decodes `raw` per `cs`; UTF-8 that does not validate falls back to
/// Windows-1252. `cut` says `raw` was truncated, so an incomplete UTF-8
/// sequence at its end is dropped rather than failing validation.
fn decode_text(raw: &[u8], cs: Charset, cut: bool) -> String {
    if cs == Charset::Utf8 {
        match std::str::from_utf8(raw) {
            Ok(s) => return s.to_string(),
            Err(e) if cut && e.error_len().is_none() => {
                if let Some(ok) = raw.get(..e.valid_up_to()) {
                    return String::from_utf8_lossy(ok).into_owned();
                }
            }
            Err(_) => {}
        }
        return raw
            .iter()
            .map(|&b| single_byte(b, Charset::Win1252))
            .collect();
    }
    raw.iter().map(|&b| single_byte(b, cs)).collect()
}

/// Removes `<...>` tags (and a trailing unclosed one).
fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for c in s.chars() {
        match (in_tag, c) {
            (false, '<') => in_tag = true,
            (true, '>') => in_tag = false,
            (false, c) => out.push(c),
            (true, _) => {}
        }
    }
    out
}

/// The page title from the first 64 KiB of an HTML `body`, or `None` when
/// there is no non-empty `<title>`. `content_type` is the response's
/// `Content-Type`; its charset wins over a `<meta>` charset.
pub fn title(body: &[u8], content_type: Option<&str>) -> Option<String> {
    let scan = body.get(..MAX_BODY).unwrap_or(body);
    // Find "<title" followed by '>' or whitespace (not "<titlebar>").
    let mut from = 0;
    let open_end = loop {
        let at = find_ci(scan, b"<title", from)?;
        let after = at + 6;
        match scan.get(after) {
            Some(b'>') => break after + 1,
            Some(b) if b.is_ascii_whitespace() || *b == b'/' => {
                let gt = scan.get(after..)?.iter().position(|&b| b == b'>')?;
                break after + gt + 1;
            }
            Some(_) => from = after,
            None => return None,
        }
    };
    let content = scan.get(open_end..)?;
    let end = match find_ci(content, b"</title", 0) {
        Some(e) => e,
        // No closing tag: up to the next tag that is not a formatting tag
        // would need a parser; take the text up to the next '<'.
        None => content
            .iter()
            .position(|&b| b == b'<')
            .unwrap_or(content.len()),
    };
    let cut = end > MAX_TITLE_RAW;
    let raw = content.get(..end.min(MAX_TITLE_RAW))?;
    let cs = content_type
        .and_then(|ct| charset_in(ct.as_bytes()))
        .or_else(|| charset_in(scan))
        .unwrap_or(Charset::Utf8);
    let text = decode_text(raw, cs, cut);
    let text = decode_entities(&strip_tags(&text));
    let text = collapse_ws(&text, MAX_TITLE);
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn golden_request() {
        let ip = Ipv4Addr::new(192, 168, 77, 1);
        let v = env!("CARGO_PKG_VERSION");
        assert_eq!(
            String::from_utf8(get_request(ip, 80, "/").unwrap()).unwrap(),
            format!(
                "GET / HTTP/1.0\r\nHost: 192.168.77.1\r\nUser-Agent: LanRing/{v}\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
            )
        );
        let r = String::from_utf8(get_request(ip, 8080, "/desc.xml?a=1").unwrap()).unwrap();
        assert!(r.starts_with("GET /desc.xml?a=1 HTTP/1.0\r\nHost: 192.168.77.1:8080\r\n"));
        for bad in [
            "",
            "x",
            "/a b",
            "/a\r\nX: y",
            "/\u{e9}",
            &format!("/{}", "a".repeat(512)),
        ] {
            assert_eq!(get_request(ip, 80, bad), None, "{bad:?}");
        }
    }

    #[test]
    fn heads() {
        let raw = b"HTTP/1.1 301 Moved\r\nServer: TestHTTPd/1.0\r\nLocation: /login\r\nX-Bad\r\n\
            content-type: text/html; charset=windows-1251\r\nContent-Length: 5\r\n\r\nhello world";
        let (h, at) = parse_head(raw).unwrap();
        assert_eq!(h.status, 301);
        assert!(h.is_redirect() && h.complete);
        assert_eq!(h.server(), Some("TestHTTPd/1.0"));
        assert_eq!(h.location(), Some("/login"));
        assert_eq!(h.content_type(), Some("text/html; charset=windows-1251"));
        assert_eq!(h.content_length(), Some(5));
        assert_eq!(&raw[at..at + 5], b"hello");
        assert_eq!(parse_response(raw).unwrap().body, b"hello");

        // Cut inside the head: complete lines are kept.
        let (h, at) = parse_head(b"HTTP/1.0 200 OK\nServer: x\nContent-Ty").unwrap();
        assert!(!h.complete);
        assert_eq!(h.server(), Some("x"));
        assert_eq!(at, 36);

        assert!(parse_head(b"").is_err());
        assert!(parse_head(b"SSH-2.0-OpenSSH_9.6\r\n").is_err());
        let long = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "a".repeat(MAX_LINE));
        assert!(parse_head(long.as_bytes()).is_err());

        let mut many = String::from("HTTP/1.1 200 OK\r\n");
        for i in 0..150 {
            many.push_str(&format!("X-{i}: v\r\n"));
        }
        many.push_str("\r\nbody");
        let r = parse_response(many.as_bytes()).unwrap();
        assert_eq!(r.head.headers.len(), MAX_HEADERS);
        assert_eq!(r.body, b"body");
        assert_eq!(r.head.content_length(), None);
    }

    #[test]
    fn chunked() {
        let body = b"4\r\nWiki\r\n6;ext=1\r\npedia \r\nE\r\nin \r\n\r\nchunks.\r\n0\r\n\r\n";
        let (d, done) = decode_chunked(body, 1000);
        assert_eq!(d, b"Wikipedia in \r\n\r\nchunks.");
        assert!(done);
        let (d, done) = decode_chunked(body, 6);
        assert_eq!(d, b"Wikipe");
        assert!(!done);
        // Truncated, lying sizes, garbage.
        let (d, done) = decode_chunked(b"10\r\nshort", 1000);
        assert_eq!((d.as_slice(), done), (&b"short"[..], false));
        assert_eq!(decode_chunked(b"FFFFFFFFF\r\nx", 1000), (vec![], false));
        assert_eq!(decode_chunked(b"zz\r\n", 1000), (vec![], false));
        assert_eq!(decode_chunked(b"", 1000), (vec![], false));
        let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n<titl\r\n8\r\ne>Hi</t>\r\n0\r\n\r\n";
        let r = parse_response(resp).unwrap();
        assert_eq!(r.body, b"<title>Hi</t>");
    }

    #[test]
    fn titles() {
        let t = |b: &[u8]| title(b, None);
        assert_eq!(
            t(b"<html><head><title>Router</title></head>").as_deref(),
            Some("Router")
        );
        assert_eq!(
            t(b"<TITLE lang=\"en\">  Web \n\t UI  </TITLE>").as_deref(),
            Some("Web UI")
        );
        assert_eq!(
            t(b"<titlebar>x</titlebar><title>Real</title>").as_deref(),
            Some("Real")
        );
        assert_eq!(
            t(b"<title>Tom &amp; Jerry &lt;3 &#8212; &#x41;&copy; &bogus;</title>").as_deref(),
            Some("Tom & Jerry <3 \u{2014} A\u{a9} &bogus;")
        );
        assert_eq!(
            t(b"<title>My <b>Router</b> &lt;b&gt;</title>").as_deref(),
            Some("My Router <b>")
        );
        assert_eq!(
            t(b"<title>No close tag\n<body>more").as_deref(),
            Some("No close tag")
        );
        assert_eq!(
            t(b"<title>No close at all").as_deref(),
            Some("No close at all")
        );
        assert_eq!(t(b"<title></title>"), None);
        assert_eq!(t(b"<title>   </title>"), None);
        assert_eq!(t(b"<html>no title</html>"), None);
        assert_eq!(t(b"<title"), None);
        assert_eq!(
            t("<title>Роутер ✓</title>".as_bytes()).as_deref(),
            Some("Роутер ✓")
        );
        // Windows-1252 bytes without a charset: invalid UTF-8 → 1252.
        assert_eq!(
            t(b"<title>Caf\xe9 \x93Bar\x94 \x81</title>").as_deref(),
            Some("Café “Bar”")
        );
        // Windows-1251 from Content-Type or <meta>.
        let cp1251 = b"<title>\xd0\xee\xf3\xf2\xe5\xf0 \xb2\xbf\xba\xb4</title>";
        assert_eq!(
            title(cp1251, Some("text/html; charset=windows-1251")).as_deref(),
            Some("Роутер Іїєґ")
        );
        let meta = b"<head><meta charset=\"cp1251\"><title>\xcf\xf0\xe8\xed\xf2\xe5\xf0</title>";
        assert_eq!(t(meta).as_deref(), Some("Принтер"));
        let equiv =
            b"<meta http-equiv=\"Content-Type\" content=\"text/html; charset=Windows-1251\">\
            <title>\xca\xe0\xec\xe5\xf0\xe0</title>";
        assert_eq!(t(equiv).as_deref(), Some("Камера"));
        // Content-Type beats <meta>.
        assert_eq!(
            title(meta, Some("text/html; charset=iso-8859-1")).as_deref(),
            Some("Ïðèíòåð")
        );
        // Gigantic title: raw is cut at 512 bytes, output at 120 chars.
        let mut big = b"<title>".to_vec();
        big.extend(std::iter::repeat_n(b'x', 100_000));
        big.extend_from_slice(b"</title>");
        assert_eq!(t(&big).unwrap().chars().count(), MAX_TITLE);
        // A multi-byte character cut at the 512-byte boundary is dropped,
        // not turned into a 1252 mojibake.
        let mut cut = b"<title>".to_vec();
        cut.extend(std::iter::repeat_n(b' ', 511));
        cut.extend_from_slice("я and more".as_bytes());
        cut.extend_from_slice(b"</title>");
        assert_eq!(t(&cut), None);
        let mut cut2 = b"<title>a".to_vec();
        cut2.extend(std::iter::repeat_n(b' ', 510));
        cut2.extend_from_slice("яя</title>".as_bytes());
        assert_eq!(t(&cut2).as_deref(), Some("a"));
        // The title must start within the first 64 KiB.
        let mut late = vec![b' '; MAX_BODY];
        late.extend_from_slice(b"<title>late</title>");
        assert_eq!(t(&late), None);
        // Control characters are dropped.
        assert_eq!(
            t(b"<title>a\x07b\x1b[31mc</title>").as_deref(),
            Some("ab[31mc")
        );
    }
}
