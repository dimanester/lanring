//! Maintainer tool: builds `crates/core/data/oui.bin` and
//! `crates/core/data/OUI-SOURCE.md` from the three IEEE Registration
//! Authority CSV listings (MA-L `oui.csv`, MA-M `mam.csv`, MA-S
//! `oui36.csv`), downloaded beforehand from standards-oui.ieee.org
//! (paths oui/oui.csv, oui28/mam.csv, oui36/oui36.csv).
//!
//! ```text
//! cargo run -p lanring-core --example gen_oui -- [--src DIR] [--out DIR] [--date YYYY-MM-DD]
//! ```
//!
//! `--src` defaults to `~/.cache/lanring-oui`, `--out` to the crate's
//! `data/` directory, `--date` (the download date) to the modification
//! date of `oui.csv`. No dependencies: the CSV reader (RFC 4180: quotes,
//! doubled quotes, BOM, CRLF, commas and line breaks inside quotes) and
//! SHA-256 are implemented here.
//!
//! `oui.bin` layout (all integers little-endian), read by `src/oui.rs`:
//!
//! ```text
//! 0   magic "OUI1"
//! 4   u16 version (1), u16 reserved (0)
//! 8   date: 12 bytes ASCII "YYYY-MM-DD", NUL padded
//! 20  u32 n24, u32 n28, u32 n36, u32 names, u32 blob_len
//! 40  [u32; n24] MA-L prefixes (24 bits), strictly ascending
//!     [u16; n24] name indices
//!     [u32; n28] MA-M prefixes (28 bits), strictly ascending
//!     [u16; n28] name indices
//!     [u64; n36] MA-S prefixes (36 bits), strictly ascending
//!     [u16; n36] name indices
//!     [u32; names + 1] name offsets into the blob (first 0, last blob_len)
//!     blob: UTF-8 names, deduplicated, trimmed, sorted
//! ```

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// File magic.
const MAGIC: &[u8; 4] = b"OUI1";
/// Format version.
const VERSION: u16 = 1;
/// Bytes of the date field.
const DATE_LEN: usize = 12;

/// The attribution sentence (also shown in the About dialog).
const ATTRIBUTION: &str = "MAC vendor data: IEEE Registration Authority public listings \
                           (MA-L, MA-M, MA-S), redistributed unmodified in compact form.";

/// One registry: CSV file name, registry name in the first column, hex
/// digits of an assignment.
const REGISTRIES: [(&str, &str, usize); 3] = [
    ("oui.csv", "MA-L", 6),
    ("mam.csv", "MA-M", 7),
    ("oui36.csv", "MA-S", 9),
];

fn main() {
    if let Err(e) = run() {
        eprintln!("gen_oui: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut src: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut date: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        match a.as_str() {
            "--src" => src = Some(PathBuf::from(value("--src")?)),
            "--out" => out = Some(PathBuf::from(value("--out")?)),
            "--date" => date = Some(value("--date")?),
            "-h" | "--help" => {
                println!("gen_oui [--src DIR] [--out DIR] [--date YYYY-MM-DD]");
                return Ok(());
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    let src = match src {
        Some(s) => s,
        None => {
            let home = std::env::var_os("HOME").ok_or("HOME is not set; pass --src")?;
            Path::new(&home).join(".cache/lanring-oui")
        }
    };
    let out = out.unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("data"));

    let mut texts = Vec::new();
    let mut sources = Vec::new();
    for (file, registry, digits) in REGISTRIES {
        let path = src.join(file);
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let text = String::from_utf8(bytes.clone()).map_err(|e| format!("{file}: {e}"))?;
        let entries = read_registry(&text, registry, digits).map_err(|e| format!("{file}: {e}"))?;
        sources.push(Source {
            file,
            size: bytes.len(),
            sha256: hex(&sha256(&bytes)),
            rows: entries.len(),
        });
        texts.push(entries);
    }
    let date = match date {
        Some(d) => d,
        None => {
            let meta = std::fs::metadata(src.join("oui.csv")).map_err(|e| e.to_string())?;
            let secs = meta
                .modified()
                .map_err(|e| e.to_string())?
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_secs();
            civil_date(secs)
        }
    };
    let [l, m, s]: [Vec<(u64, String)>; 3] = texts
        .try_into()
        .map_err(|_| "internal: three registries expected")?;
    let built = build_table(&l, &m, &s, &date)?;

    std::fs::create_dir_all(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    let bin = out.join("oui.bin");
    std::fs::write(&bin, &built.bytes).map_err(|e| format!("{}: {e}", bin.display()))?;
    let md = out.join("OUI-SOURCE.md");
    std::fs::write(&md, source_md(&date, &sources, &built))
        .map_err(|e| format!("{}: {e}", md.display()))?;
    println!(
        "oui.bin: {} bytes; MA-L {}, MA-M {}, MA-S {}; {} names; {} duplicate prefixes dropped",
        built.bytes.len(),
        built.counts[0],
        built.counts[1],
        built.counts[2],
        built.names,
        built.duplicates
    );
    Ok(())
}

/// What one CSV contributed (for OUI-SOURCE.md).
struct Source {
    file: &'static str,
    size: usize,
    sha256: String,
    rows: usize,
}

/// The built table and its statistics.
struct Built {
    bytes: Vec<u8>,
    counts: [usize; 3],
    names: usize,
    duplicates: usize,
}

fn source_md(date: &str, sources: &[Source], built: &Built) -> String {
    let mut s = String::new();
    s.push_str("# OUI data source\n\n");
    s.push_str("`oui.bin` is generated by `cargo run -p lanring-core --example gen_oui`\n");
    s.push_str("from the IEEE Registration Authority CSV listings (standards-oui.ieee.org,\n");
    s.push_str("paths `oui/oui.csv`, `oui28/mam.csv`, `oui36/oui36.csv`). Only the\n");
    s.push_str("assignment and the organization name are kept; addresses are dropped.\n");
    s.push_str("The library embeds `oui.bin`, so without one `cargo run` cannot build;\n");
    s.push_str("then compile the tool alone: `CARGO_MANIFEST_DIR=$PWD rustc --edition 2024\n");
    s.push_str("-O examples/gen_oui.rs -o /tmp/gen_oui` (in `crates/core`).\n\n");
    let _ = writeln!(s, "{ATTRIBUTION}\n");
    let _ = writeln!(s, "Downloaded: {date}\n");
    s.push_str("| file | registry | bytes | rows | SHA-256 |\n|---|---|---|---|---|\n");
    for (src, (_, registry, _)) in sources.iter().zip(REGISTRIES) {
        let _ = writeln!(
            s,
            "| `{}` | {registry} | {} | {} | `{}` |",
            src.file, src.size, src.rows, src.sha256
        );
    }
    let _ = writeln!(
        s,
        "\nResult: `oui.bin` {} bytes; {} MA-L, {} MA-M, {} MA-S prefixes; {} distinct names; \
         {} duplicate prefixes dropped (the first row of a prefix wins).",
        built.bytes.len(),
        built.counts[0],
        built.counts[1],
        built.counts[2],
        built.names,
        built.duplicates
    );
    s
}

// ---------------------------------------------------------------------------
// CSV (RFC 4180)
// ---------------------------------------------------------------------------

/// Parses CSV text into records of fields. Accepts a UTF-8 BOM, CRLF or LF
/// line ends, quoted fields with doubled quotes and embedded commas and
/// line breaks. A quote inside an unquoted field is kept literally; text
/// after a closing quote other than a separator is an error, as is an
/// unterminated quote. A final line break does not start a new record.
pub fn parse_csv(text: &str) -> Result<Vec<Vec<String>>, String> {
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut records = Vec::new();
    let mut record: Vec<String> = Vec::new();
    let mut field = String::new();
    // State: at the start of a field, inside an unquoted field, inside
    // quotes, or just after a closing quote.
    #[derive(PartialEq)]
    enum St {
        Start,
        Plain,
        Quoted,
        AfterQuote,
    }
    let mut st = St::Start;
    let mut line = 1usize;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match st {
            St::Quoted => match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                '"' => st = St::AfterQuote,
                c => {
                    if c == '\n' {
                        line += 1;
                    }
                    field.push(c);
                }
            },
            _ => match c {
                ',' => {
                    record.push(std::mem::take(&mut field));
                    st = St::Start;
                }
                '\r' if chars.peek() == Some(&'\n') => {}
                '\n' | '\r' => {
                    record.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut record));
                    st = St::Start;
                    line += 1;
                }
                '"' if st == St::Start => st = St::Quoted,
                c if st == St::AfterQuote => {
                    return Err(format!("line {line}: {c:?} after a closing quote"));
                }
                c => {
                    field.push(c);
                    st = St::Plain;
                }
            },
        }
    }
    match st {
        St::Quoted => return Err(format!("line {line}: unterminated quote")),
        St::Start if record.is_empty() && field.is_empty() => {}
        _ => {
            record.push(field);
            records.push(record);
        }
    }
    Ok(records)
}

/// Reads one IEEE registry CSV: `Registry,Assignment,Organization
/// Name,Organization Address`. Returns (prefix, trimmed name) per row;
/// every row must belong to `registry` and have a `digits`-digit hex
/// assignment. Control characters in names become spaces.
pub fn read_registry(
    text: &str,
    registry: &str,
    digits: usize,
) -> Result<Vec<(u64, String)>, String> {
    let rows = parse_csv(text)?;
    let mut rows = rows.into_iter();
    let header = rows.next().ok_or("empty file")?;
    let col = |name: &str| {
        header
            .iter()
            .position(|h| h.trim().eq_ignore_ascii_case(name))
            .ok_or(format!("no {name:?} column"))
    };
    let (c_reg, c_asg, c_name) = (
        col("Registry")?,
        col("Assignment")?,
        col("Organization Name")?,
    );
    let mut out = Vec::new();
    for (i, row) in rows.enumerate() {
        if row.iter().all(|f| f.trim().is_empty()) {
            continue;
        }
        let get = |c: usize| row.get(c).map(String::as_str).unwrap_or("");
        let line = i + 2;
        if get(c_reg).trim() != registry {
            return Err(format!(
                "row {line}: registry {:?}, expected {registry}",
                get(c_reg)
            ));
        }
        let asg = get(c_asg).trim();
        if asg.len() != digits || !asg.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("row {line}: bad assignment {asg:?}"));
        }
        let prefix = u64::from_str_radix(asg, 16).map_err(|e| format!("row {line}: {e}"))?;
        let name: String = get(c_name)
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let name = name.trim();
        if name.is_empty() {
            return Err(format!("row {line}: empty organization name"));
        }
        out.push((prefix, name.to_string()));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Table
// ---------------------------------------------------------------------------

/// Builds `oui.bin` from the three registries (any order; sorted here).
/// The first row of a duplicated prefix wins.
fn build_table(
    l: &[(u64, String)],
    m: &[(u64, String)],
    s: &[(u64, String)],
    date: &str,
) -> Result<Built, String> {
    if date.len() > DATE_LEN || !date.is_ascii() {
        return Err(format!("bad date {date:?}"));
    }
    let mut duplicates = 0usize;
    let mut dedup = |entries: &[(u64, String)]| -> BTreeMap<u64, String> {
        let mut map = BTreeMap::new();
        for (p, n) in entries {
            if map.contains_key(p) {
                duplicates += 1;
            } else {
                map.insert(*p, n.clone());
            }
        }
        map
    };
    let (l, m, s) = (dedup(l), dedup(m), dedup(s));
    if l.keys().any(|&p| p >= 1 << 24)
        || m.keys().any(|&p| p >= 1 << 28)
        || s.keys().any(|&p| p >= 1 << 36)
    {
        return Err("prefix out of range".into());
    }
    let mut names: BTreeMap<&str, u16> = BTreeMap::new();
    for n in l.values().chain(m.values()).chain(s.values()) {
        names.insert(n.as_str(), 0);
    }
    if names.len() > usize::from(u16::MAX) + 1 {
        return Err(format!("{} names do not fit a u16 index", names.len()));
    }
    let mut blob = Vec::new();
    let mut offsets = Vec::with_capacity(names.len() + 1);
    for (i, (name, idx)) in names.iter_mut().enumerate() {
        *idx = u16::try_from(i).map_err(|_| "too many names")?;
        offsets.push(u32::try_from(blob.len()).map_err(|_| "blob too large")?);
        blob.extend_from_slice(name.as_bytes());
    }
    offsets.push(u32::try_from(blob.len()).map_err(|_| "blob too large")?);
    let index = |n: &String| names.get(n.as_str()).copied().unwrap_or(0);

    let count = |n: usize| u32::try_from(n).map_err(|_| "too many entries".to_string());
    let mut b = Vec::new();
    b.extend_from_slice(MAGIC);
    b.extend_from_slice(&VERSION.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    let mut d = [0u8; DATE_LEN];
    for (o, c) in d.iter_mut().zip(date.bytes()) {
        *o = c;
    }
    b.extend_from_slice(&d);
    for n in [l.len(), m.len(), s.len(), names.len(), blob.len()] {
        b.extend_from_slice(&count(n)?.to_le_bytes());
    }
    for p in l.keys() {
        b.extend_from_slice(&(*p as u32).to_le_bytes());
    }
    for n in l.values() {
        b.extend_from_slice(&index(n).to_le_bytes());
    }
    for p in m.keys() {
        b.extend_from_slice(&(*p as u32).to_le_bytes());
    }
    for n in m.values() {
        b.extend_from_slice(&index(n).to_le_bytes());
    }
    for p in s.keys() {
        b.extend_from_slice(&p.to_le_bytes());
    }
    for n in s.values() {
        b.extend_from_slice(&index(n).to_le_bytes());
    }
    for o in &offsets {
        b.extend_from_slice(&o.to_le_bytes());
    }
    b.extend_from_slice(&blob);
    Ok(Built {
        bytes: b,
        counts: [l.len(), m.len(), s.len()],
        names: names.len(),
        duplicates,
    })
}

/// Builds a table from CSV texts (MA-L, MA-M, MA-S), for tests.
#[allow(dead_code)] // used by the round-trip test in src/oui.rs
pub fn build_from_csv(oui: &str, mam: &str, oui36: &str, date: &str) -> Result<Vec<u8>, String> {
    let l = read_registry(oui, "MA-L", 6)?;
    let m = read_registry(mam, "MA-M", 7)?;
    let s = read_registry(oui36, "MA-S", 9)?;
    build_table(&l, &m, &s, date).map(|b| b.bytes)
}

// ---------------------------------------------------------------------------
// Small helpers: SHA-256, hex, dates
// ---------------------------------------------------------------------------

/// SHA-256 (FIPS 180-4).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (wi, word) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *wi = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for (&k, &wi) in K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(v);
        }
    }
    let mut out = [0u8; 32];
    for (o, v) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *o = v.to_be_bytes();
    }
    out
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// `YYYY-MM-DD` (UTC) of a Unix time (Howard Hinnant's civil_from_days).
pub fn civil_date(unix_secs: u64) -> String {
    let z = (unix_secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}
