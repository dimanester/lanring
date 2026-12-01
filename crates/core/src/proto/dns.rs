//! mDNS queries and a bounded DNS message parser (RFC 1035, RFC 6762/6763).
//!
//! LanRing sends two kinds of mDNS questions, both with the QU bit
//! (class 0x8001, "unicast response requested") from an ephemeral port:
//!
//! * [`reverse_ptr_query`]: `d.c.b.a.in-addr.arpa PTR` to a host's
//!   `ip:5353`, answered with its `.local` name;
//! * [`services_query`]: `_services._dns-sd._udp.local PTR` to
//!   224.0.0.251:5353, answered with the service types on the link.
//!
//! [`parse`] reads any DNS message. Compression pointers must point
//! strictly backward (no loops possible), at most 16 jumps per name; a name
//! is at most 255 bytes on the wire and a label at most 63; at most
//! [`MAX_RECORDS`] records are kept. A message that ends inside a record
//! keeps the records before it and sets [`Message::truncated`].

use std::net::Ipv4Addr;

use super::reader::Reader;
use super::{OrTruncated, ParseError, Result};

/// The mDNS port.
pub const PORT: u16 = 5353;

/// The mDNS IPv4 multicast group.
pub const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);

/// The DNS-SD service type enumeration name.
pub const SERVICES_NAME: &str = "_services._dns-sd._udp.local";

/// Record type A.
pub const TYPE_A: u16 = 1;
/// Record type PTR.
pub const TYPE_PTR: u16 = 12;
/// Record type TXT.
pub const TYPE_TXT: u16 = 16;
/// Record type AAAA.
pub const TYPE_AAAA: u16 = 28;
/// Record type SRV.
pub const TYPE_SRV: u16 = 33;
/// Class IN.
pub const CLASS_IN: u16 = 1;
/// The top bit of a question class (QU: unicast response requested) or a
/// record class (cache flush).
pub const CLASS_TOP_BIT: u16 = 0x8000;

/// Most records (questions included) kept from one message.
pub const MAX_RECORDS: usize = 256;
/// Most compression jumps while reading one name.
pub const MAX_JUMPS: usize = 16;
/// Longest name on the wire, in bytes.
pub const MAX_NAME: usize = 255;
/// Longest label, in bytes.
pub const MAX_LABEL: usize = 63;
/// Most TXT strings kept from one record.
pub const MAX_TXT: usize = 32;

/// `d.c.b.a.in-addr.arpa` for `a.b.c.d`.
pub fn reverse_name(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

/// Appends `name` in wire format; `None` if a label is empty or longer than
/// 63 bytes, or the name is longer than 255 bytes.
fn encode_name(name: &str, out: &mut Vec<u8>) -> Option<()> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let start = out.len();
    if !name.is_empty() {
        for label in name.split('.') {
            let len = u8::try_from(label.len()).ok()?;
            if len == 0 || usize::from(len) > MAX_LABEL {
                return None;
            }
            out.push(len);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    (out.len() - start <= MAX_NAME).then_some(())
}

/// A one-question query (no recursion desired, as mDNS wants). `None` if
/// the name cannot be encoded.
pub fn query(id: u16, name: &str, qtype: u16, qclass: u16) -> Option<Vec<u8>> {
    let mut v = Vec::with_capacity(12 + name.len() + 6);
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    encode_name(name, &mut v)?;
    v.extend_from_slice(&qtype.to_be_bytes());
    v.extend_from_slice(&qclass.to_be_bytes());
    Some(v)
}

/// The mDNS reverse lookup `d.c.b.a.in-addr.arpa PTR`, class IN with the
/// QU bit.
pub fn reverse_ptr_query(ip: Ipv4Addr, id: u16) -> Vec<u8> {
    // The reverse name always encodes (labels of 1-7 bytes).
    query(id, &reverse_name(ip), TYPE_PTR, CLASS_IN | CLASS_TOP_BIT).unwrap_or_default()
}

/// The DNS-SD enumeration `_services._dns-sd._udp.local PTR`, class IN with
/// the QU bit.
pub fn services_query(id: u16) -> Vec<u8> {
    query(id, SERVICES_NAME, TYPE_PTR, CLASS_IN | CLASS_TOP_BIT).unwrap_or_default()
}

/// One question of a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    /// The name, labels joined by `.`, no trailing dot.
    pub name: String,
    /// The type.
    pub qtype: u16,
    /// The class including the QU bit.
    pub qclass: u16,
}

/// Decoded record data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RData {
    /// IPv4 address.
    A(Ipv4Addr),
    /// A domain name.
    Ptr(String),
    /// Service location.
    Srv {
        /// Priority.
        priority: u16,
        /// Weight.
        weight: u16,
        /// TCP/UDP port.
        port: u16,
        /// Target host name.
        target: String,
    },
    /// TXT strings (lossy UTF-8, at most [`MAX_TXT`]).
    Txt(Vec<String>),
    /// Anything else (or a record of a known type with malformed data):
    /// only its length is kept.
    Other {
        /// RDLENGTH.
        len: u16,
    },
}

/// One resource record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The owner name, labels joined by `.`, no trailing dot.
    pub name: String,
    /// The type.
    pub rtype: u16,
    /// The class without the cache-flush bit.
    pub class: u16,
    /// The mDNS cache-flush bit.
    pub cache_flush: bool,
    /// Time to live, seconds.
    pub ttl: u32,
    /// The data.
    pub data: RData,
}

/// A parsed DNS message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    /// Message id.
    pub id: u16,
    /// Flags word.
    pub flags: u16,
    /// Questions.
    pub questions: Vec<Question>,
    /// Answer records.
    pub answers: Vec<Record>,
    /// Authority records.
    pub authorities: Vec<Record>,
    /// Additional records.
    pub additionals: Vec<Record>,
    /// The message ended inside a record (or the record cap was hit); the
    /// sections hold what came before.
    pub truncated: bool,
}

impl Message {
    /// The QR bit: a response.
    pub fn is_response(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    /// The response code (0 = no error).
    pub fn rcode(&self) -> u8 {
        (self.flags & 0x000F) as u8
    }

    /// Answer and additional records.
    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.answers.iter().chain(self.additionals.iter())
    }

    /// Targets of the PTR records (answers and additionals) owned by `owner`
    /// (compared ignoring ASCII case and a trailing dot).
    pub fn ptr_targets<'a>(&'a self, owner: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        let owner = owner.strip_suffix('.').unwrap_or(owner);
        self.records().filter_map(move |r| match &r.data {
            RData::Ptr(t) if r.name.eq_ignore_ascii_case(owner) => Some(t.as_str()),
            _ => None,
        })
    }

    /// The A records (answers and additionals) as (owner, address).
    pub fn addresses(&self) -> impl Iterator<Item = (&str, Ipv4Addr)> {
        self.records().filter_map(|r| match r.data {
            RData::A(ip) => Some((r.name.as_str(), ip)),
            _ => None,
        })
    }
}

/// Reads a (possibly compressed) name at the reader's position and leaves
/// the reader after it.
fn read_name(buf: &[u8], r: &mut Reader<'_>) -> Result<String> {
    let mut cur = Reader::at(buf, r.position()).or_trunc()?;
    let mut out = String::new();
    let mut wire = 1usize; // the terminating zero
    let mut jumps = 0usize;
    let mut resume: Option<usize> = None;
    loop {
        let label_at = cur.position();
        let len = cur.u8().or_trunc()?;
        if len == 0 {
            break;
        }
        if len & 0xC0 == 0xC0 {
            let lo = cur.u8().or_trunc()?;
            let target = (usize::from(len & 0x3F) << 8) | usize::from(lo);
            if target >= label_at {
                return Err(ParseError::Invalid("dns: pointer not backward"));
            }
            jumps += 1;
            if jumps > MAX_JUMPS {
                return Err(ParseError::Invalid("dns: too many jumps"));
            }
            if resume.is_none() {
                resume = Some(cur.position());
            }
            cur.seek(target).or_trunc()?;
            continue;
        }
        if len & 0xC0 != 0 {
            return Err(ParseError::Invalid("dns: label type"));
        }
        let len = usize::from(len); // <= 63 here
        wire += len + 1;
        if wire > MAX_NAME {
            return Err(ParseError::Invalid("dns: name too long"));
        }
        let label = cur.take(len).or_trunc()?;
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(label));
    }
    r.seek(resume.unwrap_or(cur.position())).or_trunc()?;
    Ok(out)
}

/// Reads one resource record.
fn read_record(buf: &[u8], r: &mut Reader<'_>) -> Result<Record> {
    let name = read_name(buf, r)?;
    let rtype = r.u16_be().or_trunc()?;
    let class = r.u16_be().or_trunc()?;
    let ttl = r.u32_be().or_trunc()?;
    let rdlen = r.u16_be().or_trunc()?;
    let start = r.position();
    let rdata = r.take(usize::from(rdlen)).or_trunc()?;
    let end = r.position();
    let other = RData::Other { len: rdlen };
    let data = match rtype {
        TYPE_A => <[u8; 4]>::try_from(rdata)
            .map(|o| RData::A(Ipv4Addr::from(o)))
            .unwrap_or(other),
        TYPE_PTR => {
            let mut d = Reader::at(buf, start).or_trunc()?;
            match read_name(buf, &mut d) {
                Ok(t) if d.position() <= end => RData::Ptr(t),
                _ => other,
            }
        }
        TYPE_SRV => {
            let mut d = Reader::at(buf, start).or_trunc()?;
            let fixed = (d.u16_be(), d.u16_be(), d.u16_be());
            match (fixed, read_name(buf, &mut d)) {
                ((Some(priority), Some(weight), Some(port)), Ok(target)) if d.position() <= end => {
                    RData::Srv {
                        priority,
                        weight,
                        port,
                        target,
                    }
                }
                _ => other,
            }
        }
        TYPE_TXT => {
            let mut d = Reader::new(rdata);
            let mut strings = Vec::new();
            while let Some(len) = d.u8() {
                let Some(s) = d.take(usize::from(len)) else {
                    break;
                };
                if strings.len() < MAX_TXT && !s.is_empty() {
                    strings.push(String::from_utf8_lossy(s).into_owned());
                }
            }
            RData::Txt(strings)
        }
        _ => other,
    };
    Ok(Record {
        name,
        rtype,
        class: class & !CLASS_TOP_BIT,
        cache_flush: class & CLASS_TOP_BIT != 0,
        ttl,
        data,
    })
}

/// Parses a DNS message. Errors only when the 12-byte header is missing;
/// broken questions or records end the parse with
/// [`Message::truncated`] set.
pub fn parse(buf: &[u8]) -> Result<Message> {
    let mut r = Reader::new(buf);
    let id = r.u16_be().or_trunc()?;
    let flags = r.u16_be().or_trunc()?;
    let qd = r.u16_be().or_trunc()?;
    let an = r.u16_be().or_trunc()?;
    let ns = r.u16_be().or_trunc()?;
    let ar = r.u16_be().or_trunc()?;
    let mut m = Message {
        id,
        flags,
        ..Message::default()
    };
    let mut budget = MAX_RECORDS;
    for _ in 0..qd {
        if budget == 0 {
            m.truncated = true;
            return Ok(m);
        }
        budget -= 1;
        let q = read_name(buf, &mut r).and_then(|name| {
            let qtype = r.u16_be().or_trunc()?;
            let qclass = r.u16_be().or_trunc()?;
            Ok(Question {
                name,
                qtype,
                qclass,
            })
        });
        match q {
            Ok(q) => m.questions.push(q),
            Err(_) => {
                m.truncated = true;
                return Ok(m);
            }
        }
    }
    for (count, section) in [(an, 0u8), (ns, 1), (ar, 2)] {
        for _ in 0..count {
            if budget == 0 {
                m.truncated = true;
                return Ok(m);
            }
            budget -= 1;
            match read_record(buf, &mut r) {
                Ok(rec) => match section {
                    0 => m.answers.push(rec),
                    1 => m.authorities.push(rec),
                    _ => m.additionals.push(rec),
                },
                Err(_) => {
                    m.truncated = true;
                    return Ok(m);
                }
            }
        }
    }
    Ok(m)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn golden_queries() {
        let q = reverse_ptr_query(Ipv4Addr::new(192, 168, 77, 23), 0x0102);
        let mut want = vec![0x01, 0x02, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in ["23", "77", "168", "192", "in-addr", "arpa"] {
            want.push(l.len() as u8);
            want.extend_from_slice(l.as_bytes());
        }
        want.extend_from_slice(&[0, 0x00, 0x0C, 0x80, 0x01]);
        assert_eq!(q, want);

        let s = services_query(0);
        assert_eq!(&s[..12], &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(s[12], 9);
        assert_eq!(&s[13..22], b"_services");
        assert_eq!(&s[s.len() - 4..], &[0x00, 0x0C, 0x80, 0x01]);
        let back = parse(&s).unwrap();
        assert_eq!(back.questions.len(), 1);
        assert_eq!(back.questions[0].name, SERVICES_NAME);
        assert_eq!(back.questions[0].qclass, 0x8001);

        assert!(query(0, "a..b", TYPE_A, CLASS_IN).is_none());
        assert!(query(0, &"x".repeat(64), TYPE_A, CLASS_IN).is_none());
        assert!(query(0, &["abcdefghi"; 30].join("."), TYPE_A, CLASS_IN).is_none());
        assert_eq!(query(0, "", TYPE_A, CLASS_IN).unwrap().len(), 17);
    }

    /// A synthetic mDNS response with compression: answers the reverse
    /// query for 192.168.77.23 and adds A and SRV/TXT records.
    fn synthetic_response() -> Vec<u8> {
        let mut v = vec![0x01, 0x02, 0x84, 0x00, 0, 1, 0, 2, 0, 0, 0, 3];
        // Question at 12: 23.77.168.192.in-addr.arpa PTR QU.
        let qname_at = v.len();
        encode_name("23.77.168.192.in-addr.arpa", &mut v).unwrap();
        v.extend_from_slice(&[0, 12, 0x80, 1]);
        // Answer 1: <ptr to qname> PTR, cache flush, ttl 120 -> printer-7.local
        v.extend_from_slice(&[0xC0, qname_at as u8, 0, 12, 0x80, 1, 0, 0, 0, 120]);
        let rd_at = v.len();
        v.extend_from_slice(&[0, 0]);
        let host_at = v.len();
        v.extend_from_slice(b"\x09printer-7\x05local\x00");
        let rdlen = (v.len() - rd_at - 2) as u16;
        v[rd_at..rd_at + 2].copy_from_slice(&rdlen.to_be_bytes());
        let local_at = host_at + 10;
        // Answer 2: _services._dns-sd._udp.local PTR _ipp._tcp.local, both compressed.
        v.extend_from_slice(b"\x09_services\x07_dns-sd\x04_udp");
        v.extend_from_slice(&[0xC0, local_at as u8]);
        v.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0x11, 0x94, 0, 12]);
        v.extend_from_slice(b"\x04_ipp\x04_tcp");
        v.extend_from_slice(&[0xC0, local_at as u8]);
        // Additional 1: printer-7.local A 192.168.77.23
        v.extend_from_slice(&[
            0xC0,
            host_at as u8,
            0,
            1,
            0x80,
            1,
            0,
            0,
            0,
            120,
            0,
            4,
            192,
            168,
            77,
            23,
        ]);
        // Additional 2: SRV 0 0 631 printer-7.local
        v.extend_from_slice(&[
            0xC0,
            host_at as u8,
            0,
            33,
            0x80,
            1,
            0,
            0,
            0,
            120,
            0,
            8,
            0,
            0,
            0,
            0,
            2,
            0x77,
        ]);
        v.extend_from_slice(&[0xC0, host_at as u8]);
        // Additional 3: TXT "txtvers=1" "ty=Test Printer"
        v.extend_from_slice(&[0xC0, host_at as u8, 0, 16, 0x80, 1, 0, 0, 0, 120, 0, 27]);
        v.extend_from_slice(b"\x09txtvers=1\x0fty=Test Printer\x00");
        v
    }

    #[test]
    fn parses_compressed_response() {
        let pkt = synthetic_response();
        let m = parse(&pkt).unwrap();
        assert!(!m.truncated, "{m:?}");
        assert!(m.is_response());
        assert_eq!(m.rcode(), 0);
        assert_eq!(m.id, 0x0102);
        assert_eq!(m.questions[0].name, "23.77.168.192.in-addr.arpa");
        assert_eq!(m.answers.len(), 2);
        let a0 = &m.answers[0];
        assert_eq!(a0.name, "23.77.168.192.in-addr.arpa");
        assert_eq!(a0.data, RData::Ptr("printer-7.local".into()));
        assert!(a0.cache_flush);
        assert_eq!(a0.class, CLASS_IN);
        assert_eq!(a0.ttl, 120);
        assert_eq!(m.answers[1].name, SERVICES_NAME);
        assert_eq!(m.answers[1].data, RData::Ptr("_ipp._tcp.local".into()));
        let rev = reverse_name(Ipv4Addr::new(192, 168, 77, 23));
        assert_eq!(m.ptr_targets(&rev).collect::<Vec<_>>(), ["printer-7.local"]);
        assert_eq!(
            m.ptr_targets("_SERVICES._dns-sd._udp.local.")
                .collect::<Vec<_>>(),
            ["_ipp._tcp.local"]
        );
        assert_eq!(
            m.addresses().collect::<Vec<_>>(),
            [("printer-7.local", Ipv4Addr::new(192, 168, 77, 23))]
        );
        assert_eq!(
            m.additionals[1].data,
            RData::Srv {
                priority: 0,
                weight: 0,
                port: 631,
                target: "printer-7.local".into()
            }
        );
        assert_eq!(
            m.additionals[2].data,
            RData::Txt(vec!["txtvers=1".into(), "ty=Test Printer".into()])
        );
    }

    #[test]
    fn hostile_names() {
        // A pointer to itself.
        let mut p = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        p.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4]);
        let m = parse(&p).unwrap();
        assert!(m.truncated && m.answers.is_empty());
        // A forward pointer.
        let mut p = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        p.extend_from_slice(&[0xC0, 14, 0, 0]);
        assert!(parse(&p).unwrap().truncated);
        // A chain of 17 backward pointers, stored in the data of a first
        // record of an unknown type; the second record's owner uses it.
        let mut p = vec![0, 0, 0x84, 0, 0, 0, 0, 2, 0, 0, 0, 0];
        p.extend_from_slice(&[0, 0xFF, 0x00, 0, 1, 0, 0, 0, 0, 0, 3 + 2 * 17]);
        let a_at = p.len() as u8;
        p.extend_from_slice(&[1, b'a', 0]);
        let mut prev = a_at;
        for _ in 0..17 {
            let at = p.len() as u8;
            p.extend_from_slice(&[0xC0, prev]);
            prev = at;
        }
        let owner = p.len();
        p.extend_from_slice(&[0xC0, prev, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4]);
        let m = parse(&p).unwrap();
        assert!(m.truncated, "18 jumps: {m:?}");
        assert_eq!(m.answers.len(), 1);
        assert_eq!(m.answers[0].data, RData::Other { len: 37 });
        // 16 jumps are fine.
        let mut ok = p.clone();
        ok[owner + 1] = prev - 2 * 2; // skip two links: 16 jumps in total
        let m = parse(&ok).unwrap();
        assert!(!m.truncated, "{m:?}");
        assert_eq!(m.answers[1].name, "a");
        assert_eq!(m.answers[1].data, RData::A(Ipv4Addr::new(1, 2, 3, 4)));
        ok[owner + 1] = prev - 2; // 17 jumps
        assert!(parse(&ok).unwrap().truncated);
        // A 64-byte label (0x40 is a reserved label type).
        let mut p = vec![0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x40];
        p.extend_from_slice(&[b'x'; 64]);
        p.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert!(parse(&p).unwrap().truncated);
        // A name longer than 255 bytes via pointers to long labels.
        let mut p = vec![0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for _ in 0..5 {
            p.push(63);
            p.extend_from_slice(&[b'y'; 63]);
        }
        p.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert!(parse(&p).unwrap().truncated);
        // Lying counts.
        let mut p = synthetic_response();
        p[7] = 200;
        let m = parse(&p).unwrap();
        assert!(m.truncated);
        assert_eq!(
            m.answers.len(),
            5,
            "the real records are kept, re-labelled as answers"
        );
        for n in 0..p.len() {
            let _ = parse(&p[..n]);
        }
        assert_eq!(parse(&[0; 11]), Err(ParseError::Truncated));
    }
}
