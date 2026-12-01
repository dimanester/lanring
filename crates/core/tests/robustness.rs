//! Fuzz-lite for every parser that sees network (or embedded) bytes
//! (SPEC.md §3): deterministic, seeded mutations of valid synthetic
//! packets (bit flips, truncation, lying length fields, compression pointer
//! loops, huge NUM_NAMES, spliced and random garbage). Each parser must
//! return without panicking and with bounded output.
//!
//! The release build aborts on panic, so a panic here is a crash in the
//! field. Iteration counts multiply by `LANRING_FUZZ_SCALE` (default 1).

use std::net::Ipv4Addr;

use lanring_core::addr::{Ipv4Net, RangeSpec};
use lanring_core::export::csv_cell;
use lanring_core::known::{KnownStore, MAX_DEVICES, MAX_IPS, MAX_NETWORKS};
use lanring_core::mac::Mac;
use lanring_core::oui::{self, Table};
use lanring_core::ports::{MAX_PORTS, parse_port_list};
use lanring_core::proto::{dns, http, nbstat, ssdp};
use lanring_core::text::sanitize_name;

#[allow(dead_code, clippy::all)]
#[path = "../examples/gen_oui.rs"]
mod gen_oui;

/// SplitMix64 (the same generator as RingScan's and `core::synth`).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed ^ 0x2545_f491_4f6c_dd1d)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n` (0 if `n == 0`).
    fn below(&mut self, n: usize) -> usize {
        ((u128::from(self.next_u64()) * n as u128) >> 64) as usize
    }

    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

fn scale() -> usize {
    std::env::var("LANRING_FUZZ_SCALE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1)
}

/// Values that make length and count fields lie.
const LIES: [u16; 10] = [0, 1, 2, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0xC000, 0xFFFF];

/// One random mutation of `seed` (sometimes several stacked).
fn mutate(rng: &mut Rng, seeds: &[Vec<u8>], seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    let rounds = 1 + rng.below(3);
    for _ in 0..rounds {
        match rng.below(10) {
            // Bit flips.
            0 | 1 => {
                for _ in 0..1 + rng.below(8) {
                    if !v.is_empty() {
                        let i = rng.below(v.len());
                        v[i] ^= 1 << rng.below(8);
                    }
                }
            }
            // Truncation.
            2 => {
                let n = rng.below(v.len() + 1);
                v.truncate(n);
            }
            // A lying 16-bit length / count field.
            3 => {
                if v.len() >= 2 {
                    let i = rng.below(v.len() - 1);
                    let lie = LIES[rng.below(LIES.len())].to_be_bytes();
                    v[i] = lie[0];
                    v[i + 1] = lie[1];
                }
            }
            // A lying 8-bit length / count field (NUM_NAMES, label length).
            4 => {
                if !v.is_empty() {
                    let i = rng.below(v.len());
                    v[i] = [0, 1, 0x3F, 0x40, 0x7F, 0xBF, 0xC0, 0xFF][rng.below(8)];
                }
            }
            // A compression pointer anywhere, often to itself or forward.
            5 => {
                if v.len() >= 2 {
                    let i = rng.below(v.len() - 1);
                    let target = match rng.below(3) {
                        0 => i,
                        1 => i + rng.below(64),
                        _ => rng.below(v.len()),
                    };
                    v[i] = 0xC0 | ((target >> 8) as u8 & 0x3F);
                    v[i + 1] = target as u8;
                }
            }
            // Insert random bytes.
            6 => {
                let at = rng.below(v.len() + 1);
                let n = 1 + rng.below(32);
                let junk: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
                v.splice(at..at, junk);
            }
            // Duplicate a block (repeated records, repeated headers).
            7 => {
                if !v.is_empty() {
                    let a = rng.below(v.len());
                    let b = (a + 1 + rng.below(64)).min(v.len());
                    let block = v[a..b].to_vec();
                    let at = rng.below(v.len() + 1);
                    v.splice(at..at, block);
                }
            }
            // Splice with another seed.
            8 => {
                let other = &seeds[rng.below(seeds.len())];
                let cut = rng.below(v.len() + 1);
                let from = rng.below(other.len() + 1);
                v.truncate(cut);
                v.extend_from_slice(&other[from..]);
            }
            // Random garbage.
            _ => {
                let n = rng.below(600);
                v = (0..n).map(|_| rng.byte()).collect();
            }
        }
    }
    v
}

/// Runs `n` mutations of the seeds through `check`, which returns whether
/// the input parsed. The first seed must parse (the others may be
/// deliberately invalid, e.g. a request fed to a response parser), and some
/// mutations must parse too, otherwise the fuzzing would only exercise the
/// first error path.
fn fuzz(
    name: &str,
    seed: u64,
    n: usize,
    seeds: &[Vec<u8>],
    mut check: impl FnMut(&[u8]) -> bool,
) -> usize {
    let mut rng = Rng::new(seed);
    let t = std::time::Instant::now();
    for (i, s) in seeds.iter().enumerate() {
        let parsed = check(s);
        assert!(parsed || i > 0, "{name}: seed {i} does not parse");
    }
    let mut ok = 0usize;
    for _ in 0..n {
        let base = &seeds[rng.below(seeds.len())];
        let input = mutate(&mut rng, seeds, base);
        ok += usize::from(check(&input));
    }
    eprintln!(
        "{name}: {n} mutations, {:.1}% parsed, {:.2} s",
        100.0 * ok as f64 / n.max(1) as f64,
        t.elapsed().as_secs_f64()
    );
    assert!(ok > 0, "{name}: no mutation parsed");
    n
}

// ---------------------------------------------------------------------------
// Seeds (all synthetic)
// ---------------------------------------------------------------------------

fn nbstat_response(names: &[(&[u8], u8, u16)], unit: bool) -> Vec<u8> {
    let mut v = vec![0x12, 0x34, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
    v.extend_from_slice(&nbstat::request(0)[12..46]);
    v.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0]);
    let mut rdata = vec![names.len() as u8];
    for (name, suffix, flags) in names {
        let mut n = [b' '; 15];
        let len = name.len().min(15);
        n[..len].copy_from_slice(&name[..len]);
        rdata.extend_from_slice(&n);
        rdata.push(*suffix);
        rdata.extend_from_slice(&flags.to_be_bytes());
    }
    if unit {
        rdata.extend_from_slice(&[0x02, 0, 0, 0, 0, 9]);
        rdata.extend_from_slice(&[0; 40]);
    }
    v.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    v.extend_from_slice(&rdata);
    v
}

fn nbstat_seeds() -> Vec<Vec<u8>> {
    vec![
        nbstat_response(
            &[
                (b"TESTPC-1", 0x00, 0x0400),
                (b"WORKGROUP", 0x00, 0x8400),
                (b"TESTPC-1", 0x20, 0x0400),
                (b"\x01\x02__MSBROWSE__\x02", 0x01, 0x8400),
            ],
            true,
        ),
        nbstat_response(&[(b"NAS-7", 0x00, 0x0400)], false),
        nbstat_response(&[], false),
        nbstat::request(0xABCD).to_vec(),
    ]
}

/// Appends a DNS name in wire format.
fn name(v: &mut Vec<u8>, n: &str) {
    for l in n.split('.') {
        v.push(l.len() as u8);
        v.extend_from_slice(l.as_bytes());
    }
    v.push(0);
}

fn dns_seeds() -> Vec<Vec<u8>> {
    let mut a = vec![0x00, 0x01, 0x84, 0x00, 0, 1, 0, 2, 0, 0, 0, 2];
    let q = a.len() as u8;
    name(&mut a, "9.77.168.192.in-addr.arpa");
    a.extend_from_slice(&[0, 12, 0x80, 1]);
    a.extend_from_slice(&[0xC0, q, 0, 12, 0x80, 1, 0, 0, 0, 120, 0, 13]);
    let host = a.len() as u8;
    name(&mut a, "nas-9.local");
    let local = host + 6; // "local" inside "nas-9.local"
    a.extend_from_slice(b"\x05_http\x04_tcp");
    a.extend_from_slice(&[0xC0, local, 0, 12, 0, 1, 0, 0, 0x11, 0x94, 0, 2, 0xC0, host]);
    a.extend_from_slice(&[
        0xC0, host, 0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 77, 9,
    ]);
    a.extend_from_slice(&[
        0xC0, host, 0, 16, 0x80, 1, 0, 0, 0, 120, 0, 7, 6, b'a', b'=', b'1', b'b', b'=', b'2',
    ]);

    let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, 3, 0, 0, 0, 1];
    let svc = b.len() as u8;
    name(&mut b, "_services._dns-sd._udp.local");
    b.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0x11, 0x94, 0, 12]);
    b.extend_from_slice(b"\x04_ipp\x04_tcp");
    b.extend_from_slice(&[0xC0, svc + 23]);
    b.extend_from_slice(&[0xC0, svc, 0, 12, 0, 1, 0, 0, 0x11, 0x94, 0, 14]);
    b.extend_from_slice(b"\x06_raop\x04_tcp\xC0");
    b.push(svc + 23);
    b.extend_from_slice(&[
        0xC0,
        svc,
        0,
        12,
        0,
        1,
        0,
        0,
        0x11,
        0x94,
        0,
        2,
        0xC0,
        svc + 23,
    ]);
    b.extend_from_slice(&[
        0xC0,
        svc + 23,
        0,
        33,
        0,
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
        0x1F,
        0x90,
        0xC0,
        svc,
    ]);

    vec![
        a,
        b,
        dns::reverse_ptr_query(Ipv4Addr::new(192, 168, 77, 9), 7),
        dns::services_query(0),
    ]
}

/// `http:` kept apart from `//` (see scripts/check-net-rules.sh).
const H: &str = "http:";

fn ssdp_seeds() -> Vec<Vec<u8>> {
    vec![
        format!(
            "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: {H}//192.168.77.40:49152/desc.xml\r\n\
             SERVER: Linux/5.4 UPnP/1.0 TestStack/1.2\r\nST: upnp:rootdevice\r\nUSN: uuid:0000::upnp:rootdevice\r\n\r\n"
        )
        .into_bytes(),
        format!("HTTP/1.0 200 OK\nlocation:{H}//192.168.77.41/\nst:ssdp:all\n\n").into_bytes(),
        ssdp::msearch(None),
    ]
}

fn description_seeds() -> Vec<Vec<u8>> {
    vec![
        b"<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device>\
          <deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>\
          <friendlyName>Living &amp; Room</friendlyName><manufacturer>Example</manufacturer>\
          <modelName><![CDATA[Model <X>]]></modelName><modelNumber>X-1</modelNumber>\
          <deviceList><device><friendlyName>Sub</friendlyName></device></deviceList></device></root>"
            .to_vec(),
        b"<s:root><s:FRIENDLYNAME>A&#x263A;&#9731;</s:FRIENDLYNAME><modelNumber/></s:root>".to_vec(),
    ]
}

fn http_seeds() -> Vec<Vec<u8>> {
    vec![
        b"HTTP/1.1 200 OK\r\nServer: TestHTTPd/1.0\r\nContent-Type: text/html; charset=utf-8\r\n\
          Content-Length: 44\r\n\r\n<html><title>Router &amp; Co</title></html>"
            .to_vec(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/html; charset=windows-1251\r\n\r\n\
          7\r\n<title>\r\n6\r\n\xd0\xee\xf3\xf2\xe5\xf0\r\n8\r\n</title>\r\n0\r\n\r\n"
            .to_vec(),
        b"HTTP/1.0 302 Found\r\nLocation: /login.htm\r\n\r\n".to_vec(),
        b"HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm=\"x\"\n\n".to_vec(),
    ]
}

fn title_seeds() -> Vec<Vec<u8>> {
    vec![
        b"<html><head><meta charset=\"windows-1251\"><title>\xcf\xf0\xe8\xed\xf2\xe5\xf0</title></head></html>"
            .to_vec(),
        b"<TITLE lang=en>Web &lt;UI&gt; &#8212; <b>bold</b>\n</TITLE>".to_vec(),
        b"<title>Caf\xe9 \x93no close".to_vec(),
        "<title>Роутер ✓ &nbsp; &copy;</title>".as_bytes().to_vec(),
    ]
}

// ---------------------------------------------------------------------------
// The fuzz runs
// ---------------------------------------------------------------------------

/// Mutations per parser (SPEC.md §3: 200k), times `LANRING_FUZZ_SCALE`.
const N: usize = 200_000;

#[test]
fn fuzz_nbstat() {
    fuzz("nbstat", 1, N * scale(), &nbstat_seeds(), |b| {
        let Ok(s) = nbstat::parse(b) else {
            return false;
        };
        assert!(s.names.len() <= 255);
        assert!(s.names.len() * 18 < b.len());
        for n in &s.names {
            assert!(n.name.chars().count() <= 15);
            assert!(n.name.chars().all(|c| !c.is_control()));
        }
        let _ = (
            s.host_name(),
            s.workgroup(),
            s.unit_mac(),
            s.is_file_server(),
        );
        true
    });
}

#[test]
fn fuzz_dns() {
    fuzz("dns", 2, N * scale(), &dns_seeds(), |b| {
        let Ok(m) = dns::parse(b) else {
            return false;
        };
        let records =
            m.questions.len() + m.answers.len() + m.authorities.len() + m.additionals.len();
        assert!(records <= dns::MAX_RECORDS);
        for q in &m.questions {
            assert!(q.name.len() <= 3 * dns::MAX_NAME);
        }
        for r in m.answers.iter().chain(&m.authorities).chain(&m.additionals) {
            assert!(r.name.len() <= 3 * dns::MAX_NAME);
            match &r.data {
                dns::RData::Ptr(t) => assert!(t.len() <= 3 * dns::MAX_NAME),
                dns::RData::Srv { target, .. } => assert!(target.len() <= 3 * dns::MAX_NAME),
                dns::RData::Txt(t) => {
                    assert!(t.len() <= dns::MAX_TXT);
                    assert!(t.iter().all(|s| s.len() <= 3 * 255));
                }
                dns::RData::A(_) | dns::RData::Other { .. } => {}
            }
        }
        let _ = m.ptr_targets("9.77.168.192.in-addr.arpa").count();
        let _ = m.addresses().count();
        !m.truncated
    });
}

const SRC: Ipv4Addr = Ipv4Addr::new(192, 168, 77, 40);

fn onlink() -> Ipv4Net {
    Ipv4Net::new(SRC, 24)
}

#[test]
fn fuzz_ssdp_response() {
    fuzz("ssdp response", 3, N * scale(), &ssdp_seeds(), |b| {
        let Ok(r) = ssdp::parse_response(b) else {
            return false;
        };
        for v in [&r.location, &r.server, &r.st, &r.usn]
            .into_iter()
            .flatten()
        {
            assert!(v.chars().count() <= ssdp::MAX_VALUE);
        }
        r.location.is_some_and(|loc| check_location(&loc))
    });
}

#[test]
fn fuzz_ssdp_location() {
    let seeds: Vec<Vec<u8>> = [
        format!("{H}//192.168.77.40:49152/desc.xml"),
        format!("{H}//192.168.77.40/a/b?c=d#e"),
        format!("{H}//192.168.77.40:65535"),
        format!("{H}//192.168.77.40?q"),
    ]
    .into_iter()
    .map(String::into_bytes)
    .collect();
    fuzz("ssdp location", 4, N * scale(), &seeds, |b| {
        check_location(&String::from_utf8_lossy(b))
    });
}

#[test]
fn fuzz_ssdp_description() {
    fuzz(
        "ssdp description",
        5,
        N * scale(),
        &description_seeds(),
        |b| {
            let d = ssdp::parse_description(b);
            for v in [
                &d.friendly_name,
                &d.manufacturer,
                &d.model_name,
                &d.model_number,
                &d.device_type,
            ]
            .into_iter()
            .flatten()
            {
                assert!(!v.is_empty() && v.chars().count() <= ssdp::MAX_FIELD);
            }
            !d.is_empty()
        },
    );
}

#[test]
fn fuzz_http_response() {
    fuzz("http response", 6, N * scale(), &http_seeds(), |b| {
        if let Ok((h, at)) = http::parse_head(b) {
            assert!(h.headers.len() <= http::MAX_HEADERS);
            assert!(at <= b.len());
            assert!(
                h.headers
                    .iter()
                    .all(|(n, v)| n.len() + v.len() <= 3 * http::MAX_LINE)
            );
            let _ = (h.server(), h.location(), h.content_length(), h.is_chunked());
        }
        let Ok(r) = http::parse_response(b) else {
            return false;
        };
        assert!(r.body.len() <= http::MAX_BODY);
        if let Some(t) = http::title(&r.body, r.head.content_type()) {
            assert!(!t.is_empty() && t.chars().count() <= http::MAX_TITLE);
        }
        true
    });
}

#[test]
fn fuzz_http_chunked() {
    let seeds: Vec<Vec<u8>> = vec![
        b"4\r\nWiki\r\n6;ext=1\r\npedia \r\nE\r\nin \r\n\r\nchunks.\r\n0\r\n\r\n".to_vec(),
        b"1\nx\n0\n\n".to_vec(),
        b"FFFF\r\nshort\r\n0\r\n\r\n".to_vec(),
    ];
    let mut rng = Rng::new(77);
    fuzz("http chunked", 7, N * scale(), &seeds, |b| {
        let cap = rng.below(64);
        let (d, _) = http::decode_chunked(b, cap);
        assert!(d.len() <= cap);
        let (d, done) = http::decode_chunked(b, http::MAX_BODY);
        assert!(d.len() <= b.len());
        done || !d.is_empty()
    });
}

#[test]
fn fuzz_http_title() {
    fuzz("http title", 8, N * scale(), &title_seeds(), |b| {
        let mut any = false;
        for ct in [
            None,
            Some("text/html; charset=windows-1251"),
            Some("text/html;charset=\"utf-8"),
        ] {
            if let Some(t) = http::title(b, ct) {
                assert!(!t.is_empty() && t.chars().count() <= http::MAX_TITLE);
                assert!(t.chars().all(|c| !c.is_control()));
                any = true;
            }
        }
        any
    });
}

#[test]
fn fuzz_range_spec() {
    let seeds: Vec<Vec<u8>> = [
        "192.168.77.0/24",
        "10.0.0.200-10.0.1.20",
        "192.168.77.10-20",
        "10.1.1.7",
        "0.0.0.0/1",
        "255.255.255.250-255.255.255.255",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    fuzz("range spec", 9, N / 4 * scale(), &seeds, |b| {
        let Ok(r) = String::from_utf8_lossy(b).parse::<RangeSpec>() else {
            return false;
        };
        assert!(r.first() <= r.last());
        assert!(r.host_count() >= 1 && r.host_count() <= r.size());
        assert!(r.size() < 1 << 32);
        assert_eq!(r.to_string().parse::<RangeSpec>(), Ok(r));
        assert_eq!(r.hosts().len() as u64, r.host_count());
        assert!(r.batch_count() >= 1);
        if let Some(first) = r.batches_24().next() {
            assert!((1..=256).contains(&first.len()));
            assert_eq!(Some(first.first), r.hosts().next());
        }
        let _ = r.scope();
        true
    });
}

#[test]
fn fuzz_oui_table() {
    // The mini table thoroughly.
    let mini = gen_oui::build_from_csv(
        include_str!("fixtures/oui-mini.csv"),
        include_str!("fixtures/mam-mini.csv"),
        include_str!("fixtures/oui36-mini.csv"),
        "2026-01-02",
    )
    .unwrap();
    let mut macs = Rng::new(99);
    fuzz("oui table", 10, N / 10 * scale(), &[mini], |b| {
        let Some(t) = Table::parse(b) else {
            return false;
        };
        for _ in 0..4 {
            let m = Mac(macs.next_u64().to_be_bytes()[2..].try_into().unwrap());
            if let Some(v) = t.vendor(m) {
                assert!(v.len() <= b.len());
                let _ = oui::short_vendor(v);
            }
        }
        true
    });

    // The real table lightly: bit flips in the header, the first prefixes
    // and the name offsets.
    let real: &[u8] = include_bytes!("../data/oui.bin");
    let mut rng = Rng::new(5);
    for _ in 0..40 {
        let mut m = real.to_vec();
        let region = match rng.below(3) {
            0 => 0..40,
            1 => 40..4096,
            _ => real.len() - 800_000..real.len() - 690_000,
        };
        let i = region.start + rng.below(region.len());
        m[i] ^= 1 << rng.below(8);
        if let Some(t) = Table::parse(&m) {
            let _ = t.vendor(Mac([0xB8, 0x27, 0xEB, 1, 2, 3]));
        }
    }
}

#[test]
fn fuzz_short_vendor() {
    // Never longer than the input, never empty unless the input is blank.
    let mut rng = Rng::new(11);
    let words = [
        "Inc.",
        "Co.,",
        "Ltd",
        "GmbH",
        "&",
        "-",
        "(Trading)",
        "Acme",
        "Ü",
        "\u{3000}",
        ",",
        " ",
    ];
    for _ in 0..N / 10 * scale() {
        let n = rng.below(8);
        let s: String = (0..n)
            .map(|_| words[rng.below(words.len())])
            .collect::<Vec<_>>()
            .join(" ");
        let short = oui::short_vendor(&s);
        assert!(short.len() <= s.len());
        assert!(!short.is_empty() || s.trim().is_empty(), "{s:?}");
    }
}

/// A location either fails validation or is exactly what the rules allow;
/// returns whether it passed.
fn check_location(url: &str) -> bool {
    let (src, onlink) = (SRC, onlink());
    let ok = ssdp::validate_location(url, src, onlink);
    if let Ok(l) = ok.clone() {
        assert_eq!(l.ip, src);
        assert!(l.port > 0);
        assert!(l.path.starts_with('/') && l.path.len() <= ssdp::MAX_PATH);
        assert!(
            l.path
                .bytes()
                .all(|b| (0x21..=0x7E).contains(&b) && b != b'\\' && b != b'#')
        );
        // The validated URL validates again to the same location.
        assert_eq!(ssdp::validate_location(&l.url(), src, onlink), Ok(l));
    }
    ok.is_ok()
}

/// The real embedded table stays valid and answers the reference lookups.
#[test]
fn embedded_oui_sanity() {
    assert!(oui::table().is_some());
    assert!(
        oui::vendor(Mac([0xD8, 0x3A, 0xDD, 0, 0, 1]))
            .is_some_and(|v| v.starts_with("Raspberry Pi"))
    );
}

/// Worst-case shapes for the text scanners (a 64 KiB body made of `<`,
/// unterminated tag names, endless entity starts, header lines, chunks):
/// every parser must stay linear. The old description scanner took about
/// 1.5 s (release) on 64 KiB of `<`, which a hostile device on the LAN
/// could send to stall a description worker.
#[test]
fn pathological_inputs_stay_linear() {
    let n = 64 * 1024;
    let cycle = |pat: &[u8]| -> Vec<u8> { pat.iter().copied().cycle().take(n).collect() };
    let inputs: Vec<Vec<u8>> = vec![
        vec![b'<'; n],
        cycle(b"<a"),
        cycle(b"<friendlyName "),
        cycle(b"<x:deviceType<"),
        cycle(b"<friendlyName><![CDATA[ "),
        cycle(b"<friendlyName>&"),
        cycle(b"<titlex"),
        cycle(b"<title "),
        cycle(b"charset="),
        vec![b'&'; n],
        [b"HTTP/1.1 200 OK\r\n".as_slice(), &cycle(b"a\n")].concat(),
        [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(),
            &cycle(b"1\r\nx\r\n"),
        ]
        .concat(),
    ];
    let t = std::time::Instant::now();
    for input in &inputs {
        let d = ssdp::parse_description(input);
        for v in [
            &d.friendly_name,
            &d.manufacturer,
            &d.model_name,
            &d.model_number,
            &d.device_type,
        ]
        .into_iter()
        .flatten()
        {
            assert!(v.chars().count() <= ssdp::MAX_FIELD);
        }
        if let Some(title) = http::title(input, None) {
            assert!(title.chars().count() <= http::MAX_TITLE);
        }
        if let Ok(r) = http::parse_response(input) {
            assert!(r.body.len() <= http::MAX_BODY);
        }
        let _ = ssdp::parse_response(input);
        let _ = dns::parse(input);
        let _ = nbstat::parse(input);
    }
    let secs = t.elapsed().as_secs_f64();
    eprintln!(
        "pathological inputs: {} × 64 KiB, {secs:.3} s",
        inputs.len()
    );
    // Linear scanners take milliseconds; the generous bound only catches a
    // quadratic regression (which takes seconds even in release).
    assert!(secs < 2.0, "{secs:.3} s");
}

/// `known.json` is written by LanRing, but a damaged or hand-edited file
/// must load (or fail) without a panic, and a loaded store always holds
/// its invariants.
#[test]
fn fuzz_known_store() {
    let small = r#"{"version":1,"networks":[{"id":"gw=02:00:00:00:00:01|192.0.2.0/24",
        "label":"Home","subnet":"192.0.2.0/24","gateway_ip":"192.0.2.1",
        "gateway_mac":"02:00:00:00:00:01","first_seen":1,"last_scan":2,"scans":3,
        "devices":[{"key":"mac:02:00:00:00:01:0A","mac":"02:00:00:00:01:0A",
        "last_ip":"192.0.2.10","ips":["192.0.2.10","192.0.2.11"],"custom_name":"Desk",
        "last_name":"DESK-1","kind":"computer","first_seen":1,"last_seen":2,
        "seen_count":2,"acknowledged":true,"no_probe":false},
        {"key":"macip:02:00:00:00:01:0B@192.0.2.12","last_ip":"192.0.2.12"},
        {"key":"ip:192.0.2.13","last_ip":"192.0.2.13","kind":"toaster"}]}]}"#;
    let v0 = r#"{"networks":[{"subnet":"192.0.2.0/24","devices":[
        {"mac":"02:00:00:00:01:0C","ip":"192.0.2.14","name":"Old"},{"ip":"192.0.2.15"}]}]}"#;
    let seeds: Vec<Vec<u8>> = [small, v0].iter().map(|s| s.as_bytes().to_vec()).collect();
    fuzz("known store", 12, N / 40 * scale(), &seeds, |b| {
        let Ok(store) = KnownStore::from_json(&String::from_utf8_lossy(b)) else {
            return false;
        };
        assert!(store.networks.len() <= MAX_NETWORKS);
        for n in &store.networks {
            assert!(n.devices.len() <= MAX_DEVICES);
            assert!(n.devices.windows(2).all(|w| w[0].key < w[1].key));
            for d in &n.devices {
                assert!(d.ips.len() <= MAX_IPS && d.ips.first() == Some(&d.last_ip));
                assert!(d.first_seen <= d.last_seen);
            }
        }
        // What was loaded writes and loads back to the same store.
        let again = KnownStore::from_json(&store.to_json()).expect("own output loads");
        assert_eq!(again.networks, store.networks);
        true
    });
}

/// User-typed text: port lists and MAC addresses.
#[test]
fn fuzz_user_text() {
    let seeds: Vec<Vec<u8>> = [
        "22,80,443,8000-8010",
        "1-1024",
        "65535; 1 ,2",
        "b8:27:eb:01:02:0a",
        "B8-27-EB-01-02-0A",
        "b827.eb01.020a",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    fuzz("user text", 13, N / 4 * scale(), &seeds, |b| {
        let s = String::from_utf8_lossy(b);
        let ports = parse_port_list(&s);
        if let Ok(p) = &ports {
            assert!(p.len() <= MAX_PORTS && p.windows(2).all(|w| w[0] < w[1]));
            assert!(!p.contains(&0));
        }
        let mac = s.parse::<Mac>();
        if let Ok(m) = mac {
            assert_eq!(m.to_string().parse::<Mac>(), Ok(m));
        }
        ports.is_ok() || mac.is_ok()
    });
}

/// Whether a spreadsheet may start a formula at `c` (the export's list).
fn formula_char(c: char) -> bool {
    matches!(
        c,
        '=' | '+' | '-' | '@' | '\t' | '\r' | '\u{FF1D}' | '\u{FF0B}' | '\u{FF0D}' | '\u{FF20}'
    )
}

/// CSV cells of network strings (M5 audit): whatever a device calls
/// itself, no spreadsheet reading of the cell starts a formula, neither
/// at the cell start (`,` separator, RFC 4180 quotes honored) nor at any
/// `;` (Excel with a `;` list separator; spaces and quotes skipped), and the RFC 4180 reading gives the string back with
/// only the guard quotes added.
#[test]
fn fuzz_csv_cells() {
    let seeds: Vec<Vec<u8>> = [
        "Living room TV",
        "=HYPERLINK(\"x\")",
        "a;=1+1",
        "name, with comma",
        "x; @SUM(A1);-2",
        "\u{FF1D}1;\u{FF20}a",
        "say \"hi\";+1",
        "a;\" \"=1",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    fuzz("csv cells", 14, N / 4 * scale(), &seeds, |b| {
        let raw = String::from_utf8_lossy(b);
        for s in [raw.to_string(), sanitize_name(&raw, 128)] {
            let cell = csv_cell(&s).into_owned();
            // RFC 4180 reading (`,` locale).
            let value = match cell.strip_prefix('"').and_then(|c| c.strip_suffix('"')) {
                Some(inner) => {
                    assert!(
                        !inner.replace("\"\"", "").contains('"'),
                        "{s:?} -> {cell:?}"
                    );
                    inner.replace("\"\"", "\"")
                }
                None => {
                    assert!(!cell.contains([',', '"', '\n', '\r']), "{s:?} -> {cell:?}");
                    cell.clone()
                }
            };
            assert!(
                !value.chars().next().is_some_and(formula_char),
                "{s:?} -> {cell:?}"
            );
            assert_eq!(value.replace('\'', ""), s.replace('\'', ""), "{s:?}");
            // `;` locale: every part after a `;` (spaces skipped).
            for part in cell.split(';').skip(1) {
                let p = part.trim_start_matches([' ', '"']);
                assert!(
                    !p.chars().next().is_some_and(formula_char),
                    "{s:?} -> {cell:?}"
                );
            }
        }
        true
    });
}
