//! Bounded builders and parsers for the packets LanRing sends and receives
//! (SPEC.md §1.1, §3). Parsers read bytes only through [`reader::Reader`]
//! and never panic on any input; their outputs are bounded (name lengths,
//! record counts, line counts, body sizes are capped).
//!
//! * [`nbstat`]: NetBIOS node status (UDP 137).
//! * [`dns`]: mDNS queries and a DNS message parser (UDP 5353).
//! * [`ssdp`]: SSDP M-SEARCH, its responses, `LOCATION` validation and the
//!   UPnP device description (UDP 1900, HTTP).
//! * [`http`]: the HTTP GET used for page titles and device descriptions,
//!   the response head, chunked bodies and `<title>`.
//! * [`wol`]: the Wake-on-LAN magic packet.

#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use std::fmt;

pub mod dns;
pub mod http;
pub mod nbstat;
pub mod reader;
pub mod ssdp;
pub mod wol;

/// Why a packet could not be parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The input ended before a complete message.
    Truncated,
    /// The input is not a message of the expected kind, or violates a bound
    /// (the static string names the rule, for logs and tests).
    Invalid(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Truncated => f.write_str("truncated packet"),
            ParseError::Invalid(why) => write!(f, "invalid packet: {why}"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Shorthand for parser results.
pub type Result<T> = std::result::Result<T, ParseError>;

/// Maps a failed [`reader::Reader`] read to [`ParseError::Truncated`].
pub(crate) trait OrTruncated<T> {
    /// `Some(v)` → `Ok(v)`, `None` → `Err(Truncated)`.
    fn or_trunc(self) -> Result<T>;
}

impl<T> OrTruncated<T> for Option<T> {
    fn or_trunc(self) -> Result<T> {
        self.ok_or(ParseError::Truncated)
    }
}

/// Finds `needle` in `hay` ignoring ASCII case, starting at `from`; returns
/// the absolute offset.
pub(crate) fn find_ci(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() {
        return (from <= hay.len()).then_some(from);
    }
    let tail = hay.get(from..)?;
    tail.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|p| p + from)
}

/// Collapses runs of whitespace (and drops control characters) into single
/// spaces, trims, and caps the result at `max_chars` characters.
pub(crate) fn collapse_ws(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut n = 0usize;
    let mut pending_space = false;
    for c in s.chars() {
        if c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if c.is_control() {
            continue;
        }
        if pending_space {
            if n + 1 >= max_chars {
                break;
            }
            out.push(' ');
            n += 1;
            pending_space = false;
        }
        if n >= max_chars {
            break;
        }
        out.push(c);
        n += 1;
    }
    out
}

/// Decodes the XML/HTML character references in `s`: the XML five
/// (`&amp; &lt; &gt; &quot; &apos;`), a few common HTML names, and numeric
/// references (`&#228;`, `&#xE4;`). Unknown or malformed references stay
/// as written; invalid code points become U+FFFD.
pub(crate) fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        let (before, after) = rest.split_at(amp);
        out.push_str(before);
        // `after` starts with '&'; a reference ends at ';' within 10 bytes.
        let body = after.get(1..).unwrap_or("");
        let semi = body.bytes().take(10).position(|b| b == b';');
        let decoded = semi.and_then(|i| body.get(..i)).and_then(entity);
        match (decoded, semi) {
            (Some(c), Some(i)) => {
                out.push(c);
                rest = body.get(i + 1..).unwrap_or("");
            }
            _ => {
                out.push('&');
                rest = body;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The character for one reference name (without `&` and `;`).
fn entity(name: &str) -> Option<char> {
    if let Some(num) = name.strip_prefix('#') {
        let code = match num.strip_prefix(['x', 'X']) {
            Some(hex) if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
                u32::from_str_radix(hex, 16).ok()?
            }
            None if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) => {
                num.parse::<u32>().ok()?
            }
            _ => return None,
        };
        return Some(match code {
            0 => '\u{FFFD}',
            c => char::from_u32(c).unwrap_or('\u{FFFD}'),
        });
    }
    Some(match name {
        "amp" | "AMP" => '&',
        "lt" | "LT" => '<',
        "gt" | "GT" => '>',
        "quot" | "QUOT" => '"',
        "apos" => '\'',
        "nbsp" => '\u{A0}',
        "copy" => '©',
        "reg" => '®',
        "trade" => '™',
        "ndash" => '–',
        "mdash" => '—',
        "hellip" => '…',
        "laquo" => '«',
        "raquo" => '»',
        "middot" => '·',
        "bull" => '•',
        "deg" => '°',
        "euro" => '€',
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(find_ci(b"abcTITLEx", b"title", 0), Some(3));
        assert_eq!(find_ci(b"abcTITLEx", b"title", 4), None);
        assert_eq!(find_ci(b"ab", b"abc", 0), None);
        assert_eq!(find_ci(b"ab", b"a", 9), None);
        assert_eq!(collapse_ws("  a \t\n b\u{7}c  ", 120), "a bc");
        assert_eq!(collapse_ws("abcdef", 3), "abc");
        assert_eq!(collapse_ws("ab cdef", 3), "ab");
        assert_eq!(
            decode_entities("a&amp;b &lt;&#65;&#x42;&#X43;&gt; &bogus; & &#0; &#xD800; &nbsp;"),
            "a&b <ABC> &bogus; & \u{FFFD} \u{FFFD} \u{A0}"
        );
        assert_eq!(decode_entities("&#;&#x;&#+65;&amp"), "&#;&#x;&#+65;&amp");
    }
}
