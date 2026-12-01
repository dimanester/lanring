//! NetBIOS node status (NBSTAT, RFC 1002 §4.2.17-18), UDP port 137.
//!
//! [`request`] builds the 50-byte wildcard (`*`) node status query that
//! `nbtstat -A` sends; [`parse`] reads the reply: the NetBIOS name table
//! (host name = first unique name with suffix 0x00, workgroup = first group
//! name with suffix 0x00, suffix 0x20 = file server) and the UNIT_ID (a
//! MAC address, often zero or wrong; ARP wins, SPEC.md §2.3).

use super::reader::Reader;
use super::{OrTruncated, ParseError, Result};
use crate::mac::Mac;

/// The UDP port of the NetBIOS name service.
pub const PORT: u16 = 137;

/// Length of the request.
pub const REQUEST_LEN: usize = 50;

/// Record type NBSTAT.
const TYPE_NBSTAT: u16 = 0x0021;

/// Size of one name table entry: 15 name bytes, suffix, 2 flag bytes.
const ENTRY_LEN: usize = 18;

/// Flag bit of a group name.
const FLAG_GROUP: u16 = 0x8000;

/// The node status request for the wildcard name `*`, with transaction id
/// `txid`.
pub fn request(txid: u16) -> [u8; REQUEST_LEN] {
    let mut out = [0u8; REQUEST_LEN];
    let mut v: Vec<u8> = Vec::with_capacity(REQUEST_LEN);
    v.extend_from_slice(&txid.to_be_bytes());
    v.extend_from_slice(&[0x00, 0x00]); // flags: query, opcode 0, no broadcast
    v.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
    v.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN, NS, AR
    // First-level encoding of "*" padded with 15 NULs: each nibble + 'A'.
    v.push(0x20);
    let mut name = [0u8; 16];
    if let Some(first) = name.first_mut() {
        *first = b'*';
    }
    for b in name {
        v.push(b'A' + (b >> 4));
        v.push(b'A' + (b & 0x0F));
    }
    v.push(0x00);
    v.extend_from_slice(&TYPE_NBSTAT.to_be_bytes());
    v.extend_from_slice(&[0x00, 0x01]); // class IN
    for (o, b) in out.iter_mut().zip(v) {
        *o = b;
    }
    out
}

/// One entry of the remote name table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NbName {
    /// The name: the 15 raw bytes read as Latin-1, non-printable characters
    /// dropped, trailing spaces trimmed.
    pub name: String,
    /// The 16th byte (service suffix): 0x00 workstation, 0x20 file server,
    /// 0x1D/0x1E browser, …
    pub suffix: u8,
    /// A group name (workgroup, domain) rather than a unique one.
    pub group: bool,
}

/// A parsed node status response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NbStat {
    /// The transaction id; the caller matches it with its request.
    pub txid: u16,
    /// The name table, in the order the host sent it (≤ 255 entries).
    pub names: Vec<NbName>,
    /// The UNIT_ID field (usually the adapter MAC), when present.
    pub unit_id: Option<[u8; 6]>,
}

impl NbStat {
    /// The host name: the first unique name with suffix 0x00.
    pub fn host_name(&self) -> Option<&str> {
        self.names
            .iter()
            .find(|n| n.suffix == 0x00 && !n.group && !n.name.is_empty())
            .map(|n| n.name.as_str())
    }

    /// The workgroup or domain: the first group name with suffix 0x00.
    pub fn workgroup(&self) -> Option<&str> {
        self.names
            .iter()
            .find(|n| n.suffix == 0x00 && n.group && !n.name.is_empty())
            .map(|n| n.name.as_str())
    }

    /// Whether the host announces a file server (unique suffix 0x20).
    pub fn is_file_server(&self) -> bool {
        self.names.iter().any(|n| n.suffix == 0x20 && !n.group)
    }

    /// UNIT_ID as a MAC, unless it is zero or broadcast.
    pub fn unit_mac(&self) -> Option<Mac> {
        self.unit_id.map(Mac).filter(|m| !m.is_null_or_bcast())
    }
}

/// Skips an encoded DNS-style name (labels or a compression pointer).
fn skip_name(r: &mut Reader<'_>) -> Result<()> {
    let mut total = 0usize;
    loop {
        let len = r.u8().or_trunc()?;
        match len {
            0 => return Ok(()),
            l if l & 0xC0 == 0xC0 => {
                r.skip(1).or_trunc()?;
                return Ok(());
            }
            l if l & 0xC0 != 0 => return Err(ParseError::Invalid("nbstat: label type")),
            l => {
                total += usize::from(l) + 1;
                if total > 255 {
                    return Err(ParseError::Invalid("nbstat: name too long"));
                }
                r.skip(usize::from(l)).or_trunc()?;
            }
        }
    }
}

/// Parses a node status response. NUM_NAMES is bounded by the data that is
/// actually present: a reply claiming more entries than it carries yields
/// the complete ones.
pub fn parse(buf: &[u8]) -> Result<NbStat> {
    let mut r = Reader::new(buf);
    let txid = r.u16_be().or_trunc()?;
    let flags = r.u16_be().or_trunc()?;
    if flags & 0x8000 == 0 {
        return Err(ParseError::Invalid("nbstat: not a response"));
    }
    if flags & 0x000F != 0 {
        return Err(ParseError::Invalid("nbstat: error rcode"));
    }
    let qd = r.u16_be().or_trunc()?;
    let an = r.u16_be().or_trunc()?;
    r.skip(4).or_trunc()?;
    if an == 0 {
        return Err(ParseError::Invalid("nbstat: no answer"));
    }
    // Responses normally carry no question; skip any (bounded by the data).
    for _ in 0..qd.min(4) {
        skip_name(&mut r)?;
        r.skip(4).or_trunc()?;
    }
    skip_name(&mut r)?;
    let rtype = r.u16_be().or_trunc()?;
    if rtype != TYPE_NBSTAT {
        return Err(ParseError::Invalid("nbstat: answer type"));
    }
    let _class = r.u16_be().or_trunc()?;
    let _ttl = r.u32_be().or_trunc()?;
    let rdlen = usize::from(r.u16_be().or_trunc()?);
    // A lying RDLENGTH is clamped to the data present.
    let rdata = r.take(rdlen.min(r.remaining())).or_trunc()?;
    let mut d = Reader::new(rdata);
    let num = usize::from(d.u8().or_trunc()?);
    let num = num.min(d.remaining() / ENTRY_LEN);
    let mut names = Vec::with_capacity(num);
    for _ in 0..num {
        let raw: [u8; 15] = d.array().or_trunc()?;
        let suffix = d.u8().or_trunc()?;
        let flags = d.u16_be().or_trunc()?;
        names.push(NbName {
            name: latin1_printable(&raw),
            suffix,
            group: flags & FLAG_GROUP != 0,
        });
    }
    let unit_id = d.array::<6>();
    Ok(NbStat {
        txid,
        names,
        unit_id,
    })
}

/// Raw name bytes as Latin-1, keeping printable characters only, trimmed.
fn latin1_printable(raw: &[u8]) -> String {
    let s: String = raw
        .iter()
        .filter(|&&b| (0x20..=0x7E).contains(&b) || b >= 0xA0)
        .map(|&b| char::from(b))
        .collect();
    s.trim().to_string()
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn golden_request() {
        let want: [u8; 50] = [
            0x12, 0x34, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, //
            0x20, b'C', b'K', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
            b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
            b'A', b'A', b'A', b'A', b'A', 0x00, 0x00, 0x21, 0x00, 0x01,
        ];
        assert_eq!(request(0x1234), want);
    }

    /// Builds a synthetic response with the given entries.
    fn response(txid: u16, entries: &[(&[u8], u8, bool)], unit: Option<[u8; 6]>) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&txid.to_be_bytes());
        v.extend_from_slice(&[0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]);
        let req = request(0);
        v.extend_from_slice(&req[12..46]); // the encoded "*" name
        v.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0]);
        let mut rdata = vec![entries.len() as u8];
        for (name, suffix, group) in entries {
            let mut n = [b' '; 15];
            n[..name.len()].copy_from_slice(name);
            rdata.extend_from_slice(&n);
            rdata.push(*suffix);
            rdata.extend_from_slice(&(if *group { 0x8400u16 } else { 0x0400 }).to_be_bytes());
        }
        if let Some(u) = unit {
            rdata.extend_from_slice(&u);
            rdata.extend_from_slice(&[0u8; 40]); // statistics
        }
        v.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        v.extend_from_slice(&rdata);
        v
    }

    #[test]
    fn synthetic_response() {
        let unit = [0x02, 0x00, 0x00, 0x00, 0x00, 0x07];
        let pkt = response(
            0xBEEF,
            &[
                (b"\x01\x02__MSBROWSE__\x02", 0x01, true),
                (b"DESKTOP-TEST7", 0x00, false),
                (b"WORKGROUP", 0x00, true),
                (b"DESKTOP-TEST7", 0x20, false),
                (b"WORKGROUP", 0x1E, true),
                (b"CAF\xC9", 0x03, false),
            ],
            Some(unit),
        );
        let s = parse(&pkt).unwrap();
        assert_eq!(s.txid, 0xBEEF);
        assert_eq!(s.names.len(), 6);
        assert_eq!(s.names[0].name, "__MSBROWSE__");
        assert_eq!(s.host_name(), Some("DESKTOP-TEST7"));
        assert_eq!(s.workgroup(), Some("WORKGROUP"));
        assert!(s.is_file_server());
        assert_eq!(s.names[5].name, "CAFÉ");
        assert_eq!(s.unit_id, Some(unit));
        assert_eq!(s.unit_mac(), Some(Mac(unit)));

        let zero = parse(&response(1, &[(b"NAS", 0, false)], Some([0; 6]))).unwrap();
        assert_eq!(zero.unit_mac(), None);
        assert_eq!(zero.workgroup(), None);
        let none = parse(&response(1, &[(b"NAS", 0, false)], None)).unwrap();
        assert_eq!(none.unit_id, None);
    }

    #[test]
    fn lying_and_broken() {
        let mut pkt = response(7, &[(b"A", 0, false), (b"B", 0, false)], None);
        // NUM_NAMES says 255; only two entries are present.
        let num_at = pkt.len() - 2 * ENTRY_LEN - 1;
        pkt[num_at] = 255;
        assert_eq!(parse(&pkt).unwrap().names.len(), 2);
        // RDLENGTH larger than the packet.
        let rdlen_at = num_at - 2;
        pkt[rdlen_at] = 0xFF;
        pkt[rdlen_at + 1] = 0xFF;
        assert_eq!(parse(&pkt).unwrap().names.len(), 2);
        // Truncated everywhere: never a panic.
        for n in 0..pkt.len() {
            let _ = parse(&pkt[..n]);
        }
        assert_eq!(parse(&[]), Err(ParseError::Truncated));
        // A query is not a response.
        assert!(parse(&request(1)).is_err());
    }
}
