//! IPv4 networks, scan ranges and address scopes (SPEC.md §1.1, §2.5).
//!
//! * [`Ipv4Net`] is an address with a prefix length, normalized to its
//!   network address.
//! * [`RangeSpec`] is what the user asks to scan: a CIDR network, a range
//!   `a.b.c.d-e` or `a.b.c.d-w.x.y.z`, or a single address.
//!   [`RangeSpec::hosts`] drops the network and broadcast addresses of a
//!   CIDR network's *real* prefix only: inside `10.0.4.0/22` the addresses
//!   `10.0.5.0` and `10.0.5.255` are ordinary hosts, and an explicit range
//!   keeps every address it names.
//! * [`RangeSpec::batches_24`] splits the hosts into `/24`-aligned
//!   [`Batch`]es, the unit the scan pipeline works in.
//! * [`Scope`] classifies an address ([`scope_of`]) or a whole range
//!   ([`RangeSpec::scope`], the worst case over all its addresses).

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// An IPv4 network: `addr` is the network address (host bits zero), `prefix`
/// is 0..=32.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ipv4Net {
    addr: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Net {
    /// The network containing `ip` with the given prefix length (clamped to
    /// 32); host bits are cleared.
    pub fn new(ip: Ipv4Addr, prefix: u8) -> Ipv4Net {
        let prefix = prefix.min(32);
        Ipv4Net {
            addr: Ipv4Addr::from(u32::from(ip) & mask(prefix)),
            prefix,
        }
    }

    /// The network address.
    pub fn addr(self) -> Ipv4Addr {
        self.addr
    }

    /// The prefix length.
    pub fn prefix(self) -> u8 {
        self.prefix
    }

    /// The netmask, e.g. 255.255.255.0 for /24.
    pub fn netmask(self) -> Ipv4Addr {
        Ipv4Addr::from(mask(self.prefix))
    }

    /// The first address (the network address itself).
    pub fn first(self) -> Ipv4Addr {
        self.addr
    }

    /// The last address (the broadcast address for prefixes below 31).
    pub fn last(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) | !mask(self.prefix))
    }

    /// The directed broadcast address, if the network has one (prefix < 31).
    pub fn broadcast(self) -> Option<Ipv4Addr> {
        (self.prefix < 31).then(|| self.last())
    }

    /// Number of addresses in the network, including network and broadcast.
    pub fn size(self) -> u64 {
        1u64 << (32 - u32::from(self.prefix))
    }

    /// Whether `ip` is inside the network.
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask(self.prefix) == u32::from(self.addr)
    }

    /// Whether `other` lies entirely inside this network.
    pub fn contains_net(self, other: Ipv4Net) -> bool {
        other.prefix >= self.prefix && self.contains(other.addr)
    }

    /// Whether `ip` is a usable host address of this network: inside it and,
    /// for prefixes below 31, neither the network nor the broadcast address.
    pub fn is_host(self, ip: Ipv4Addr) -> bool {
        self.contains(ip)
            && (self.prefix >= 31 || (ip != self.first() && Some(ip) != self.broadcast()))
    }

    /// The host addresses: all addresses for /31 and /32, otherwise without
    /// the network and broadcast addresses.
    pub fn hosts(self) -> Hosts {
        let (first, last) = host_bounds(self);
        Hosts::new(first, last)
    }

    /// The `/24` block containing `ip`.
    pub fn block_24(ip: Ipv4Addr) -> Ipv4Net {
        Ipv4Net::new(ip, 24)
    }
}

/// The netmask of a prefix length as a number.
fn mask(prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        p => u32::MAX << (32 - u32::from(p.min(32))),
    }
}

/// First and last host of a network (as numbers), per [`Ipv4Net::hosts`].
fn host_bounds(net: Ipv4Net) -> (u32, u32) {
    let first = u32::from(net.first());
    let last = u32::from(net.last());
    if net.prefix() >= 31 {
        (first, last)
    } else {
        // prefix <= 30: at least four addresses, so +1 / -1 cannot wrap.
        (first + 1, last - 1)
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Why a string is not an IPv4 network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseNetError;

impl fmt::Display for ParseNetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not an IPv4 network (a.b.c.d/len)")
    }
}

impl std::error::Error for ParseNetError {}

impl FromStr for Ipv4Net {
    type Err = ParseNetError;

    /// `a.b.c.d/len`; host bits are cleared (`192.168.77.7/24` →
    /// `192.168.77.0/24`). A bare address is a /32.
    fn from_str(s: &str) -> Result<Ipv4Net, ParseNetError> {
        let s = s.trim();
        let (ip, prefix) = match s.split_once('/') {
            Some((ip, p)) => {
                if p.is_empty() || p.len() > 2 || !p.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(ParseNetError);
                }
                let p: u8 = p.parse().map_err(|_| ParseNetError)?;
                if p > 32 {
                    return Err(ParseNetError);
                }
                (ip, p)
            }
            None => (s, 32),
        };
        let ip: Ipv4Addr = ip.parse().map_err(|_| ParseNetError)?;
        Ok(Ipv4Net::new(ip, prefix))
    }
}

// ---------------------------------------------------------------------------
// Host iterator
// ---------------------------------------------------------------------------

/// Iterator over a contiguous run of IPv4 addresses (inclusive bounds),
/// returned by [`RangeSpec::hosts`], [`Ipv4Net::hosts`] and
/// [`Batch::hosts`]. It is exact-size and double-ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hosts {
    // u64 so that a run ending at 255.255.255.255 needs no special case.
    next: u64,
    end: u64, // exclusive
}

impl Hosts {
    fn new(first: u32, last: u32) -> Hosts {
        Hosts {
            next: u64::from(first),
            end: u64::from(last) + 1,
        }
    }
}

impl Iterator for Hosts {
    type Item = Ipv4Addr;

    fn next(&mut self) -> Option<Ipv4Addr> {
        if self.next >= self.end {
            return None;
        }
        let ip = u32::try_from(self.next).ok()?;
        self.next += 1;
        Some(Ipv4Addr::from(ip))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.end.saturating_sub(self.next);
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        (n, Some(n))
    }
}

impl DoubleEndedIterator for Hosts {
    fn next_back(&mut self) -> Option<Ipv4Addr> {
        if self.next >= self.end {
            return None;
        }
        self.end -= 1;
        u32::try_from(self.end).ok().map(Ipv4Addr::from)
    }
}

impl ExactSizeIterator for Hosts {}

impl std::iter::FusedIterator for Hosts {}

// ---------------------------------------------------------------------------
// RangeSpec
// ---------------------------------------------------------------------------

/// The form a [`RangeSpec`] was written in; it decides how
/// [`RangeSpec::hosts`] treats the edge addresses and how it is displayed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RangeKind {
    /// A CIDR network (`a.b.c.d/len`): network and broadcast are skipped.
    Net(Ipv4Net),
    /// An explicit range (`a.b.c.d-e` or `a.b.c.d-w.x.y.z`): every address
    /// is a host.
    Span,
    /// A single address.
    Single,
}

/// A scan target: a CIDR network, an explicit range or one address.
///
/// Invariant: `first <= last`. Parsing refuses `/0` and a range spanning
/// the whole IPv4 space; size caps (4096 with confirmation, 65,536 hard)
/// are the engine's business, see SPEC.md §2.5.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RangeSpec {
    first: Ipv4Addr,
    last: Ipv4Addr,
    kind: RangeKind,
}

/// Why a string is not a scan range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseRangeError {
    /// Empty input.
    Empty,
    /// Not an IPv4 address, CIDR network or range.
    Syntax,
    /// The prefix length is not 1..=32.
    BadPrefix,
    /// The range ends before it starts (`.20-10`).
    Reversed,
    /// The range covers the whole IPv4 space (`/0`).
    WholeSpace,
}

impl fmt::Display for ParseRangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ParseRangeError::Empty => "empty range",
            ParseRangeError::Syntax => {
                "not an IPv4 range (a.b.c.d/len, a.b.c.d-e, a.b.c.d-w.x.y.z or a.b.c.d)"
            }
            ParseRangeError::BadPrefix => "prefix length must be 1..32",
            ParseRangeError::Reversed => "the range ends before it starts",
            ParseRangeError::WholeSpace => "the whole IPv4 space is not a scan range",
        })
    }
}

impl std::error::Error for ParseRangeError {}

impl RangeSpec {
    /// A CIDR network.
    pub fn net(net: Ipv4Net) -> RangeSpec {
        RangeSpec {
            first: net.first(),
            last: net.last(),
            kind: RangeKind::Net(net),
        }
    }

    /// An explicit range; `None` when `last < first`.
    pub fn span(first: Ipv4Addr, last: Ipv4Addr) -> Option<RangeSpec> {
        (first <= last).then_some(RangeSpec {
            first,
            last,
            kind: RangeKind::Span,
        })
    }

    /// One address.
    pub fn single(ip: Ipv4Addr) -> RangeSpec {
        RangeSpec {
            first: ip,
            last: ip,
            kind: RangeKind::Single,
        }
    }

    /// The form the range was given in.
    pub fn kind(&self) -> RangeKind {
        self.kind
    }

    /// The CIDR network, if the range was given as one.
    pub fn as_net(&self) -> Option<Ipv4Net> {
        match self.kind {
            RangeKind::Net(n) => Some(n),
            _ => None,
        }
    }

    /// The lowest address covered (for a CIDR network: its network address).
    pub fn first(&self) -> Ipv4Addr {
        self.first
    }

    /// The highest address covered (for a CIDR network: its broadcast).
    pub fn last(&self) -> Ipv4Addr {
        self.last
    }

    /// Number of addresses covered, including a CIDR network's network and
    /// broadcast addresses.
    pub fn size(&self) -> u64 {
        u64::from(u32::from(self.last)) - u64::from(u32::from(self.first)) + 1
    }

    /// Number of addresses [`hosts`](RangeSpec::hosts) yields.
    pub fn host_count(&self) -> u64 {
        let (a, b) = self.host_bounds();
        u64::from(b) - u64::from(a) + 1
    }

    /// The addresses to scan, in ascending order: a CIDR network without its
    /// network and broadcast address (all of them for /31 and /32), an
    /// explicit range or a single address as given.
    pub fn hosts(&self) -> Hosts {
        let (a, b) = self.host_bounds();
        Hosts::new(a, b)
    }

    fn host_bounds(&self) -> (u32, u32) {
        match self.kind {
            RangeKind::Net(n) => host_bounds(n),
            RangeKind::Span | RangeKind::Single => (u32::from(self.first), u32::from(self.last)),
        }
    }

    /// Whether `ip` lies between [`first`](RangeSpec::first) and
    /// [`last`](RangeSpec::last) (network and broadcast included).
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.first <= ip && ip <= self.last
    }

    /// Whether `ip` is one of the [`hosts`](RangeSpec::hosts).
    pub fn contains_host(&self, ip: Ipv4Addr) -> bool {
        let (a, b) = self.host_bounds();
        let ip = u32::from(ip);
        a <= ip && ip <= b
    }

    /// Whether the whole range lies inside `net` (e.g. the adapter's on-link
    /// prefix: then the scan is on-link, otherwise routed).
    pub fn within(&self, net: Ipv4Net) -> bool {
        net.contains(self.first) && net.contains(self.last)
    }

    /// Whether the range and `net` share at least one address.
    pub fn overlaps(&self, net: Ipv4Net) -> bool {
        self.first <= net.last() && net.first() <= self.last
    }

    /// The smallest CIDR network that covers the whole range.
    pub fn covering_net(&self) -> Ipv4Net {
        let diff = u32::from(self.first) ^ u32::from(self.last);
        // Number of leading bits the two bounds share (32 when equal).
        let prefix = u8::try_from(diff.leading_zeros()).unwrap_or(32);
        Ipv4Net::new(self.first, prefix)
    }

    /// The hosts split into `/24`-aligned batches, in ascending order. A
    /// `/22` gives four batches (`.1-.255`, `.0-.255`, `.0-.255`, `.0-.254`);
    /// `10.0.0.200-10.0.1.20` gives two.
    pub fn batches_24(&self) -> Batches {
        let (a, b) = self.host_bounds();
        Batches {
            next: u64::from(a),
            last: u64::from(b),
        }
    }

    /// Number of batches [`batches_24`](RangeSpec::batches_24) yields.
    pub fn batch_count(&self) -> u64 {
        let (a, b) = self.host_bounds();
        u64::from(b >> 8) - u64::from(a >> 8) + 1
    }

    /// The worst [`Scope`] over all covered addresses (see
    /// [`Scope::rank`]): a range touching loopback, multicast or reserved
    /// space gets that scope, one touching any public address is
    /// [`Scope::Public`].
    pub fn scope(&self) -> Scope {
        range_scope(u32::from(self.first), u32::from(self.last))
    }
}

impl fmt::Display for RangeSpec {
    /// `192.168.77.0/24`, `192.168.77.10-20`, `10.0.0.200-10.0.1.20` or
    /// `192.168.77.7`; parsing the output gives the same `RangeSpec`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            RangeKind::Net(n) => write!(f, "{n}"),
            RangeKind::Single => write!(f, "{}", self.first),
            RangeKind::Span => {
                let [a, b, c, d] = self.first.octets();
                let [w, x, y, z] = self.last.octets();
                if (a, b, c) == (w, x, y) {
                    write!(f, "{a}.{b}.{c}.{d}-{z}")
                } else {
                    write!(f, "{}-{}", self.first, self.last)
                }
            }
        }
    }
}

impl FromStr for RangeSpec {
    type Err = ParseRangeError;

    /// Accepts `a.b.c.d/len` (host bits cleared, len 1..=32),
    /// `a.b.c.d-e` (last octet), `a.b.c.d-w.x.y.z` and `a.b.c.d`.
    /// Whitespace around the input and around `-` is ignored.
    fn from_str(s: &str) -> Result<RangeSpec, ParseRangeError> {
        let s = s.trim();
        if s.is_empty() {
            return Err(ParseRangeError::Empty);
        }
        let parse_ip = |t: &str| {
            t.trim()
                .parse::<Ipv4Addr>()
                .map_err(|_| ParseRangeError::Syntax)
        };
        if let Some((ip, p)) = s.split_once('/') {
            let ip = parse_ip(ip)?;
            let p = p.trim();
            if p.is_empty() || p.len() > 2 || !p.bytes().all(|c| c.is_ascii_digit()) {
                return Err(ParseRangeError::BadPrefix);
            }
            let p: u8 = p.parse().map_err(|_| ParseRangeError::BadPrefix)?;
            return match p {
                0 => Err(ParseRangeError::WholeSpace),
                1..=32 => Ok(RangeSpec::net(Ipv4Net::new(ip, p))),
                _ => Err(ParseRangeError::BadPrefix),
            };
        }
        if let Some((a, b)) = s.split_once('-') {
            let first = parse_ip(a)?;
            let b = b.trim();
            let last = if b.contains('.') {
                parse_ip(b)?
            } else {
                if b.is_empty() || b.len() > 3 || !b.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(ParseRangeError::Syntax);
                }
                let z: u8 = b.parse().map_err(|_| ParseRangeError::Syntax)?;
                let [p, q, r, _] = first.octets();
                Ipv4Addr::new(p, q, r, z)
            };
            if last < first {
                return Err(ParseRangeError::Reversed);
            }
            if first == Ipv4Addr::UNSPECIFIED && last == Ipv4Addr::BROADCAST {
                return Err(ParseRangeError::WholeSpace);
            }
            return Ok(RangeSpec {
                first,
                last,
                kind: RangeKind::Span,
            });
        }
        Ok(RangeSpec::single(parse_ip(s)?))
    }
}

// ---------------------------------------------------------------------------
// Batches
// ---------------------------------------------------------------------------

/// The hosts of a range that fall into one `/24` block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Batch {
    /// The `/24` block.
    pub block: Ipv4Net,
    /// The first host of the batch (inside `block`).
    pub first: Ipv4Addr,
    /// The last host of the batch (inside `block`, `>= first`).
    pub last: Ipv4Addr,
}

impl Batch {
    /// The hosts of the batch in ascending order.
    pub fn hosts(&self) -> Hosts {
        Hosts::new(u32::from(self.first), u32::from(self.last))
    }

    /// Number of hosts (1..=256).
    pub fn len(&self) -> u32 {
        u32::from(self.last) - u32::from(self.first) + 1
    }

    /// Always false: a batch has at least one host.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Whether `ip` is one of the batch's hosts.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.first <= ip && ip <= self.last
    }
}

/// Iterator over the `/24` batches of a range, from [`RangeSpec::batches_24`].
#[derive(Clone, Debug)]
pub struct Batches {
    next: u64,
    last: u64, // inclusive
}

impl Iterator for Batches {
    type Item = Batch;

    fn next(&mut self) -> Option<Batch> {
        if self.next > self.last {
            return None;
        }
        let first = u32::try_from(self.next).ok()?;
        let block_end = u64::from(first | 0xFF);
        let end = block_end.min(self.last);
        let last = u32::try_from(end).ok()?;
        self.next = end + 1;
        Some(Batch {
            block: Ipv4Net::new(Ipv4Addr::from(first), 24),
            first: Ipv4Addr::from(first),
            last: Ipv4Addr::from(last),
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        if self.next > self.last {
            return (0, Some(0));
        }
        let n = (self.last >> 8) - (self.next >> 8) + 1;
        let n = usize::try_from(n).unwrap_or(usize::MAX);
        (n, Some(n))
    }
}

impl ExactSizeIterator for Batches {}

impl std::iter::FusedIterator for Batches {}

// ---------------------------------------------------------------------------
// Scope
// ---------------------------------------------------------------------------

/// What kind of address space an address belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    /// RFC 1918: 10/8, 172.16/12, 192.168/16.
    Private,
    /// RFC 6598 shared address space (carrier-grade NAT): 100.64/10.
    Cgnat,
    /// RFC 3927: 169.254/16.
    LinkLocal,
    /// 127/8.
    Loopback,
    /// 224/4.
    Multicast,
    /// Anything else: globally routed address space.
    Public,
    /// Not usable for hosts: 0/8, 192.0.0/24, the documentation networks
    /// (192.0.2/24, 198.51.100/24, 203.0.113/24), benchmarking (198.18/15)
    /// and 240/4 including the limited broadcast 255.255.255.255.
    Reserved,
}

impl Scope {
    /// Severity used for the worst case over a range: Private 0, LinkLocal
    /// 1, Cgnat 2, Public 3, Loopback 4, Multicast 5, Reserved 6.
    pub fn rank(self) -> u8 {
        match self {
            Scope::Private => 0,
            Scope::LinkLocal => 1,
            Scope::Cgnat => 2,
            Scope::Public => 3,
            Scope::Loopback => 4,
            Scope::Multicast => 5,
            Scope::Reserved => 6,
        }
    }

    /// The worse of two scopes (by [`rank`](Scope::rank)).
    pub fn worst(self, other: Scope) -> Scope {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }

    /// Scans of this scope are refused outright (loopback, multicast,
    /// reserved; SPEC.md §2.5).
    pub fn is_refused(self) -> bool {
        matches!(self, Scope::Loopback | Scope::Multicast | Scope::Reserved)
    }

    /// Scans of this scope need a confirmation in the GUI or
    /// `--allow-public` in the CLI: every scannable scope except
    /// [`Scope::Private`].
    pub fn needs_confirmation(self) -> bool {
        !self.is_refused() && self != Scope::Private
    }

    /// A stable lower-case name (`"private"`, `"cgnat"`, `"link-local"`,
    /// `"loopback"`, `"multicast"`, `"public"`, `"reserved"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Private => "private",
            Scope::Cgnat => "cgnat",
            Scope::LinkLocal => "link-local",
            Scope::Loopback => "loopback",
            Scope::Multicast => "multicast",
            Scope::Public => "public",
            Scope::Reserved => "reserved",
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Special-purpose blocks, sorted by start address, non-overlapping:
/// (first, last, scope). Everything in between is [`Scope::Public`].
const SPECIAL: &[(u32, u32, Scope)] = &[
    (0x0000_0000, 0x00FF_FFFF, Scope::Reserved),  // 0.0.0.0/8
    (0x0A00_0000, 0x0AFF_FFFF, Scope::Private),   // 10.0.0.0/8
    (0x6440_0000, 0x647F_FFFF, Scope::Cgnat),     // 100.64.0.0/10
    (0x7F00_0000, 0x7FFF_FFFF, Scope::Loopback),  // 127.0.0.0/8
    (0xA9FE_0000, 0xA9FE_FFFF, Scope::LinkLocal), // 169.254.0.0/16
    (0xAC10_0000, 0xAC1F_FFFF, Scope::Private),   // 172.16.0.0/12
    (0xC000_0000, 0xC000_00FF, Scope::Reserved),  // 192.0.0.0/24
    (0xC000_0200, 0xC000_02FF, Scope::Reserved),  // 192.0.2.0/24
    (0xC0A8_0000, 0xC0A8_FFFF, Scope::Private),   // 192.168.0.0/16
    (0xC612_0000, 0xC613_FFFF, Scope::Reserved),  // 198.18.0.0/15
    (0xC633_6400, 0xC633_64FF, Scope::Reserved),  // 198.51.100.0/24
    (0xCB00_7100, 0xCB00_71FF, Scope::Reserved),  // 203.0.113.0/24
    (0xE000_0000, 0xEFFF_FFFF, Scope::Multicast), // 224.0.0.0/4
    (0xF000_0000, 0xFFFF_FFFF, Scope::Reserved),  // 240.0.0.0/4
];

/// The scope of one address.
pub fn scope_of(ip: Ipv4Addr) -> Scope {
    let ip = u32::from(ip);
    SPECIAL
        .iter()
        .find(|&&(a, b, _)| a <= ip && ip <= b)
        .map_or(Scope::Public, |&(_, _, s)| s)
}

/// Whether `ip` is an RFC 1918 private address.
pub fn is_private(ip: Ipv4Addr) -> bool {
    scope_of(ip) == Scope::Private
}

/// The worst scope over `first..=last`, without iterating the addresses.
fn range_scope(first: u32, last: u32) -> Scope {
    let mut worst: Option<Scope> = None;
    let mut add = |s: Scope| worst = Some(worst.map_or(s, |w| w.worst(s)));
    // Walk the gaps and blocks that intersect [first, last].
    let mut cur = u64::from(first);
    let last = u64::from(last);
    for &(a, b, s) in SPECIAL {
        let (a, b) = (u64::from(a), u64::from(b));
        if b < cur {
            continue;
        }
        if cur > last {
            break;
        }
        if a > cur {
            // A public gap before this block.
            add(Scope::Public);
        }
        if a <= last {
            add(s);
        }
        cur = b + 1;
    }
    if cur <= last {
        add(Scope::Public);
    }
    worst.unwrap_or(Scope::Public)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn range(s: &str) -> RangeSpec {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn basics() {
        let n: Ipv4Net = "192.168.77.77/24".parse().unwrap();
        assert_eq!(n.addr(), ip("192.168.77.0"));
        assert_eq!(n.to_string(), "192.168.77.0/24");
        assert_eq!(n.netmask(), ip("255.255.255.0"));
        assert_eq!(n.last(), ip("192.168.77.255"));
        assert_eq!(n.broadcast(), Some(ip("192.168.77.255")));
        assert_eq!(n.size(), 256);
        assert!(n.contains(ip("192.168.77.1")));
        assert!(!n.contains(ip("192.168.78.1")));

        let wide: Ipv4Net = "10.0.4.0/22".parse().unwrap();
        assert_eq!(wide.last(), ip("10.0.7.255"));
        assert!(wide.contains_net("10.0.5.0/24".parse().unwrap()));
        assert!(!wide.contains_net("10.0.0.0/16".parse().unwrap()));

        let all: Ipv4Net = "0.0.0.0/0".parse().unwrap();
        assert_eq!(all.size(), 1 << 32);
        assert!(all.contains(ip("8.8.8.8")));

        let p2p: Ipv4Net = "10.1.1.1/31".parse().unwrap();
        assert_eq!(p2p.broadcast(), None);
        let host: Ipv4Net = "10.1.1.1".parse().unwrap();
        assert_eq!(host.prefix(), 32);
        assert_eq!(host.size(), 1);
    }

    #[test]
    fn parse_errors() {
        for bad in [
            "",
            "192.168.77.0/",
            "192.168.77.0/33",
            "192.168.77.0/-1",
            "192.168.77.0/024",
            "192.168.1/24",
            "fe80::1/64",
            "192.168.77.0/24/1",
        ] {
            assert!(bad.parse::<Ipv4Net>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn net_hosts() {
        let n: Ipv4Net = "10.0.4.0/22".parse().unwrap();
        assert!(!n.is_host(ip("10.0.4.0")));
        assert!(n.is_host(ip("10.0.5.0")));
        assert!(n.is_host(ip("10.0.5.255")));
        assert!(!n.is_host(ip("10.0.7.255")));
        assert_eq!(n.hosts().len(), 1022);
        let p2p: Ipv4Net = "10.1.1.0/31".parse().unwrap();
        assert!(p2p.is_host(ip("10.1.1.0")) && p2p.is_host(ip("10.1.1.1")));
        assert_eq!(
            Ipv4Net::block_24(ip("192.168.77.9")).to_string(),
            "192.168.77.0/24"
        );
    }

    /// (input, display, first host, last host, host count, size, batches)
    #[test]
    fn range_table() {
        #[rustfmt::skip]
        let table: &[(&str, &str, &str, &str, u64, u64, u64)] = &[
            ("192.168.77.0/24", "192.168.77.0/24", "192.168.77.1", "192.168.77.254", 254, 256, 1),
            ("192.168.77.9/24", "192.168.77.0/24", "192.168.77.1", "192.168.77.254", 254, 256, 1),
            ("10.0.4.0/22", "10.0.4.0/22", "10.0.4.1", "10.0.7.254", 1022, 1024, 4),
            ("192.168.77.128/25", "192.168.77.128/25", "192.168.77.129", "192.168.77.254", 126, 128, 1),
            ("10.1.1.0/30", "10.1.1.0/30", "10.1.1.1", "10.1.1.2", 2, 4, 1),
            ("10.1.1.0/31", "10.1.1.0/31", "10.1.1.0", "10.1.1.1", 2, 2, 1),
            ("10.1.1.7/32", "10.1.1.7/32", "10.1.1.7", "10.1.1.7", 1, 1, 1),
            ("10.1.1.7", "10.1.1.7", "10.1.1.7", "10.1.1.7", 1, 1, 1),
            ("192.168.77.10-20", "192.168.77.10-20", "192.168.77.10", "192.168.77.20", 11, 11, 1),
            ("192.168.77.0-255", "192.168.77.0-255", "192.168.77.0", "192.168.77.255", 256, 256, 1),
            (" 192.168.77.5 - 5 ", "192.168.77.5-5", "192.168.77.5", "192.168.77.5", 1, 1, 1),
            ("10.0.0.200-10.0.1.20", "10.0.0.200-10.0.1.20", "10.0.0.200", "10.0.1.20", 77, 77, 2),
            ("10.0.0.0-10.0.3.255", "10.0.0.0-10.0.3.255", "10.0.0.0", "10.0.3.255", 1024, 1024, 4),
            ("10.0.0.0/16", "10.0.0.0/16", "10.0.0.1", "10.0.255.254", 65534, 65536, 256),
            ("255.255.255.0-255.255.255.255", "255.255.255.0-255", "255.255.255.0", "255.255.255.255", 256, 256, 1),
            ("0.0.0.0/1", "0.0.0.0/1", "0.0.0.1", "127.255.255.254", (1 << 31) - 2, 1 << 31, 1 << 23),
        ];
        for &(input, display, first, last, count, size, batches) in table {
            let r = range(input);
            assert_eq!(r.to_string(), display, "{input}");
            assert_eq!(range(display), r, "round trip {input}");
            let mut hosts = r.hosts();
            assert_eq!(hosts.len() as u64, count, "{input}");
            assert_eq!(r.host_count(), count, "{input}");
            assert_eq!(hosts.next(), Some(ip(first)), "{input}");
            assert_eq!(r.hosts().next_back(), Some(ip(last)), "{input}");
            assert_eq!(r.size(), size, "{input}");
            assert_eq!(r.batch_count(), batches, "{input}");
            assert_eq!(r.batches_24().len() as u64, batches, "{input}");
            assert!(
                r.contains_host(ip(first)) && r.contains_host(ip(last)),
                "{input}"
            );
        }
    }

    #[test]
    fn range_errors() {
        use ParseRangeError::*;
        for (bad, want) in [
            ("", Empty),
            ("   ", Empty),
            ("0.0.0.0/0", WholeSpace),
            ("8.8.8.8/0", WholeSpace),
            ("0.0.0.0-255.255.255.255", WholeSpace),
            ("192.168.77.0/33", BadPrefix),
            ("192.168.77.0/", BadPrefix),
            ("192.168.77.0/x", BadPrefix),
            ("192.168.77.0/024", BadPrefix),
            ("192.168.77.20-10", Reversed),
            ("192.168.77.20-192.168.77.19", Reversed),
            ("10.0.1.0-10.0.0.255", Reversed),
            ("192.168.77.1-256", Syntax),
            ("192.168.77.1-", Syntax),
            ("192.168.77.1-+5", Syntax),
            ("-192.168.77.1", Syntax),
            ("192.168.77", Syntax),
            ("192.168.077.1", Syntax),
            ("192.168.77.1-2-3", Syntax),
            ("fe80::1", Syntax),
            ("host.example", Syntax),
        ] {
            assert_eq!(bad.parse::<RangeSpec>(), Err(want), "{bad:?}");
        }
        assert_eq!(RangeSpec::span(ip("10.0.0.2"), ip("10.0.0.1")), None);
    }

    #[test]
    fn interior_zero_and_255_are_hosts_in_a_22() {
        let r = range("10.0.4.0/22");
        let hosts: Vec<Ipv4Addr> = r.hosts().collect();
        for inner in [
            "10.0.4.255",
            "10.0.5.0",
            "10.0.5.255",
            "10.0.6.0",
            "10.0.7.0",
        ] {
            assert!(hosts.contains(&ip(inner)), "{inner}");
            assert!(r.contains_host(ip(inner)), "{inner}");
        }
        assert!(!hosts.contains(&ip("10.0.4.0")));
        assert!(!hosts.contains(&ip("10.0.7.255")));
        assert!(r.contains(ip("10.0.4.0")) && !r.contains_host(ip("10.0.4.0")));
        assert!(!r.contains(ip("10.0.8.0")));
    }

    #[test]
    fn batches() {
        let got: Vec<(String, String, String, u32)> = range("10.0.4.0/22")
            .batches_24()
            .map(|b| {
                (
                    b.block.to_string(),
                    b.first.to_string(),
                    b.last.to_string(),
                    b.len(),
                )
            })
            .collect();
        let want = [
            ("10.0.4.0/24", "10.0.4.1", "10.0.4.255", 255),
            ("10.0.5.0/24", "10.0.5.0", "10.0.5.255", 256),
            ("10.0.6.0/24", "10.0.6.0", "10.0.6.255", 256),
            ("10.0.7.0/24", "10.0.7.0", "10.0.7.254", 255),
        ];
        assert_eq!(got.len(), want.len());
        for (g, w) in got.iter().zip(want) {
            assert_eq!((g.0.as_str(), g.1.as_str(), g.2.as_str(), g.3), w);
        }

        // Crossing a /24 boundary.
        let b: Vec<Batch> = range("10.0.0.200-10.0.2.3").batches_24().collect();
        assert_eq!(b.len(), 3);
        assert_eq!(
            (b[0].first, b[0].last),
            (ip("10.0.0.200"), ip("10.0.0.255"))
        );
        assert_eq!((b[1].first, b[1].last), (ip("10.0.1.0"), ip("10.0.1.255")));
        assert_eq!((b[2].first, b[2].last), (ip("10.0.2.0"), ip("10.0.2.3")));
        assert_eq!(b[2].hosts().count(), 4);
        assert!(b[1].contains(ip("10.0.1.77")) && !b[1].contains(ip("10.0.2.0")));
        let total: u32 = b.iter().map(Batch::len).sum();
        assert_eq!(u64::from(total), range("10.0.0.200-10.0.2.3").host_count());

        // Batches concatenate to exactly the hosts.
        for s in [
            "192.168.77.0/23",
            "10.9.8.7-10.9.10.1",
            "10.1.1.0/31",
            "10.0.0.0/20",
        ] {
            let r = range(s);
            let flat: Vec<Ipv4Addr> = r.batches_24().flat_map(|b| b.hosts()).collect();
            let hosts: Vec<Ipv4Addr> = r.hosts().collect();
            assert_eq!(flat, hosts, "{s}");
            assert!(
                r.batches_24()
                    .all(|b| b.block.prefix() == 24 && b.block.contains(b.last))
            );
        }

        // The very top of the address space does not overflow.
        let top: Vec<Batch> = range("255.255.255.250-255.255.255.255")
            .batches_24()
            .collect();
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].hosts().count(), 6);
    }

    #[test]
    fn scopes() {
        use Scope::*;
        for (a, want) in [
            ("10.0.0.1", Private),
            ("172.16.0.1", Private),
            ("172.31.255.255", Private),
            ("172.32.0.1", Public),
            ("172.15.255.255", Public),
            ("192.168.77.1", Private),
            ("100.64.0.1", Cgnat),
            ("100.127.255.255", Cgnat),
            ("100.128.0.0", Public),
            ("169.254.1.1", LinkLocal),
            ("127.0.0.1", Loopback),
            ("127.255.255.254", Loopback),
            ("224.0.0.251", Multicast),
            ("239.255.255.250", Multicast),
            ("0.0.0.0", Reserved),
            ("0.1.2.3", Reserved),
            ("192.0.2.5", Reserved),
            ("198.51.100.5", Reserved),
            ("203.0.113.5", Reserved),
            ("198.18.0.1", Reserved),
            ("198.19.255.255", Reserved),
            ("240.0.0.1", Reserved),
            ("255.255.255.255", Reserved),
            ("8.8.8.8", Public),
            ("1.1.1.1", Public),
            ("192.0.1.1", Public),
            ("223.255.255.255", Public),
        ] {
            assert_eq!(scope_of(ip(a)), want, "{a}");
            assert_eq!(range(a).scope(), want, "range {a}");
        }
        assert!(is_private(ip("192.168.77.1")) && !is_private(ip("100.64.0.1")));

        for (r, want) in [
            ("192.168.77.0/24", Private),
            ("10.0.0.0/8", Private),
            ("172.16.0.0/12", Private),
            ("172.16.0.0/11", Public),
            ("100.64.0.0/10", Cgnat),
            ("100.64.0.0/9", Public),
            ("169.254.0.0/16", LinkLocal),
            ("169.253.255.255-169.254.0.10", Public),
            ("10.255.255.0-11.0.0.5", Public),
            ("126.255.255.0-127.0.0.5", Loopback),
            ("192.0.1.0-192.0.2.10", Reserved),
            ("192.168.0.0/15", Public),
            ("223.255.255.0-224.0.0.1", Multicast),
            ("239.255.255.0-240.0.0.1", Reserved),
            ("128.0.0.0/1", Reserved),
            ("0.0.0.0/1", Reserved),
            ("1.0.0.0/8", Public),
            ("9.255.255.0-10.0.0.5", Public),
        ] {
            assert_eq!(range(r).scope(), want, "{r}");
        }

        assert!(Loopback.is_refused() && Multicast.is_refused() && Reserved.is_refused());
        assert!(!Private.needs_confirmation() && !Private.is_refused());
        assert!(Public.needs_confirmation() && Cgnat.needs_confirmation());
        assert!(LinkLocal.needs_confirmation());
        assert!(!Reserved.needs_confirmation());
        assert_eq!(Private.worst(Public), Public);
        assert_eq!(Reserved.worst(Public), Reserved);
        assert_eq!(LinkLocal.to_string(), "link-local");
    }

    #[test]
    fn helpers() {
        let r = range("192.168.77.10-20");
        let onlink: Ipv4Net = "192.168.77.0/24".parse().unwrap();
        assert!(r.within(onlink));
        assert!(!range("192.168.77.250-192.168.78.2").within(onlink));
        assert!(range("192.168.77.250-192.168.78.2").overlaps(onlink));
        assert!(!range("192.168.78.0/24").overlaps(onlink));
        assert_eq!(
            range("192.168.77.250-192.168.78.2")
                .covering_net()
                .to_string(),
            "192.168.76.0/22"
        );
        assert_eq!(range("10.0.0.7").covering_net().to_string(), "10.0.0.7/32");
        assert_eq!(
            range("10.0.4.0/22").covering_net().to_string(),
            "10.0.4.0/22"
        );
        assert_eq!(range("10.0.4.0/22").as_net().map(|n| n.prefix()), Some(22));
        assert_eq!(r.as_net(), None);
        assert_eq!(r.kind(), RangeKind::Span);
        assert_eq!(RangeSpec::single(ip("10.0.0.1")).kind(), RangeKind::Single);
    }
}
